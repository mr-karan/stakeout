package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/metrics"
	"github.com/mr-karan/stakeout/internal/probe"
)

func testStatus() incident.StatusSnapshot {
	return incident.StatusSnapshot{
		State: incident.StateHealthy,
		Since: time.Date(2026, 7, 10, 0, 0, 0, 0, time.UTC),
		Families: []incident.ProbeSummary{
			{Family: "icmp", Target: "cloudflare", FailStreak: 0, LossRatio: 0},
		},
		Recent: []incident.Incident{},
	}
}

func newTestServer(t *testing.T) (*Server, *metrics.Metrics) {
	t.Helper()
	m := metrics.New("test", "abc123")
	s := New("127.0.0.1:0", m, testStatus, nil)
	return s, m
}

func do(t *testing.T, s *Server, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	s.httpServer.Handler.ServeHTTP(rec, req)
	return rec
}

func TestMetricsEndpoint(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(t, s, http.MethodGet, "/metrics")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "stakeout_build_info") {
		t.Errorf("expected /metrics body to contain stakeout_build_info, got: %s", rec.Body.String())
	}
}

func TestHealthzStaleWhenNoResults(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(t, s, http.MethodGet, "/healthz")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /healthz = %d, want 503", rec.Code)
	}
	if rec.Body.String() != "stale" {
		t.Errorf("body = %q, want %q", rec.Body.String(), "stale")
	}
}

func TestHealthzOKAfterResult(t *testing.T) {
	s, m := newTestServer(t)
	m.RecordResult(probe.Result{
		Family:   probe.FamilyICMP,
		Target:   "cloudflare",
		Time:     time.Now(),
		Duration: 10 * time.Millisecond,
		Success:  true,
		Fields:   map[string]float64{"rtt_seconds": 0.01},
	})
	rec := do(t, s, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "ok" {
		t.Errorf("body = %q, want %q", rec.Body.String(), "ok")
	}
}

func TestHealthzMethodNotAllowed(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(t, s, http.MethodPost, "/healthz")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz = %d, want 405", rec.Code)
	}
}

func TestStatusEndpoint(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(t, s, http.MethodGet, "/api/v1/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}

	var got incident.StatusSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	want := testStatus()
	if got.State != want.State {
		t.Errorf("State = %q, want %q", got.State, want.State)
	}
	if len(got.Families) != 1 || got.Families[0].Target != "cloudflare" {
		t.Errorf("Families = %+v, want one entry for cloudflare", got.Families)
	}
}

func TestStatusMethodNotAllowed(t *testing.T) {
	s, _ := newTestServer(t)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := do(t, s, method, "/api/v1/status")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/v1/status = %d, want 405", method, rec.Code)
		}
	}
}
