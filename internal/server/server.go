// Package server exposes stakeout's HTTP surface: Prometheus metrics, a
// liveness probe, and a read-only JSON status endpoint. All three bind only
// to the address handed to New (loopback, enforced by config validation) —
// see SPEC.md §10.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/metrics"
)

const healthyStaleAfter = 60 * time.Second

// Server is stakeout's HTTP server: /metrics, /healthz, /api/v1/status.
type Server struct {
	httpServer *http.Server
	logger     *slog.Logger
}

// New builds a Server bound to addr. status is called fresh on every
// GET /api/v1/status request; it must be safe to call concurrently.
func New(addr string, m *metrics.Metrics, status func() incident.StatusSnapshot, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.Registry(), promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", healthzHandler(m))
	mux.HandleFunc("/api/v1/status", statusHandler(status))

	return &Server{
		httpServer: &http.Server{
			Addr:              addr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		},
		logger: logger,
	}
}

// healthzHandler reports 200 "ok" when metrics have been recorded recently,
// else 503 "stale".
func healthzHandler(m *metrics.Metrics) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if m.Healthy(healthyStaleAfter) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("stale"))
	}
}

// statusHandler serves the read-only StatusSnapshot as JSON. Any method
// other than GET is rejected with 405.
func statusHandler(status func() incident.StatusSnapshot) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(status()); err != nil {
			slog.Error("server: failed to encode status response", "error", err)
		}
	}
}

// Run listens and serves until ctx is cancelled, then gracefully shuts down
// with a 5s deadline. It returns any error other than the expected
// server-closed/context-cancelled outcomes of a clean shutdown.
func (s *Server) Run(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("server: listening", "addr", s.httpServer.Addr)
		errCh <- s.httpServer.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
			s.logger.Warn("server: graceful shutdown failed", "error", err)
			return err
		}
		<-errCh // drain the ListenAndServe goroutine
		return nil
	}
}
