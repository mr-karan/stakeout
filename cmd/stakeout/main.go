// Command stakeout continuously probes the local network, WAN, DNS, and
// HTTPS paths; classifies degradations into evidence-backed incident
// hypotheses; persists a durable incident journal; and exposes Prometheus
// metrics + a read-only status API on 127.0.0.1. See SPEC.md for the full
// contract; this file only wires the pieces together (§11).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/diag"
	"github.com/mr-karan/stakeout/internal/engine"
	"github.com/mr-karan/stakeout/internal/journal"
	"github.com/mr-karan/stakeout/internal/metrics"
	"github.com/mr-karan/stakeout/internal/netstate"
	"github.com/mr-karan/stakeout/internal/probe"
	"github.com/mr-karan/stakeout/internal/server"
)

// version/commit are injected at build time via:
//
//	-ldflags "-X main.version=... -X main.commit=..."
//
// (see Dockerfile). Left as "dev"/"unknown" for local `go build`.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	configPath := flag.String("config", "/etc/stakeout/config.yaml", "path to config.yaml")
	healthcheck := flag.Bool("healthcheck", false, "run a one-shot healthz check against listen_addr and exit 0/1")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("stakeout %s (%s)\n", version, commit)
		return
	}

	if *healthcheck {
		os.Exit(runHealthcheck(*configPath))
	}

	if err := run(*configPath); err != nil {
		slog.Error("stakeout: fatal", "error", err)
		os.Exit(1)
	}
}

// runHealthcheck loads just enough config to know listen_addr, then GETs
// /healthz with a 3s timeout. Used as the Docker HEALTHCHECK command so no
// extra binaries (curl, wget) are needed in the image.
func runHealthcheck(configPath string) int {
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stakeout: healthcheck: loading config: %v\n", err)
		return 1
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/healthz", cfg.ListenAddr))
	if err != nil {
		fmt.Fprintf(os.Stderr, "stakeout: healthcheck: %v\n", err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "stakeout: healthcheck: /healthz returned %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

// run performs the full normal-mode wiring and blocks until the process
// receives SIGINT/SIGTERM, then shuts down every component in order.
func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	logger := newLogger(cfg.LogLevel)
	slog.SetDefault(logger)

	if cfg.AllowNonLoopback && isNonLoopbackAddr(cfg.ListenAddr) {
		logger.Warn("stakeout: listen_addr is non-loopback with allow_non_loopback=true; " +
			"/metrics and /api/v1/status are exposed beyond localhost with no authentication")
	}

	m := metrics.New(version, commit)

	j, err := journal.Open(cfg.DataDir, cfg.Retention, logger)
	if err != nil {
		return fmt.Errorf("opening journal: %w", err)
	}

	active, err := j.ActiveIncident()
	if err != nil {
		return fmt.Errorf("reading active incident: %w", err)
	}

	collector := netstate.NewCollector("/proc", "/sys", 5*time.Second, logger)
	collector.SetFailureHook(m.IncDiagFailure)
	m.MustRegister(netstate.NewPromCollector(collector))

	diagRunner := diag.NewRunner(cfg.Diagnostics, cfg.WAN, collector, j, m, logger)

	eng := engine.New(cfg.Incidents, cfg.WAN, cfg, j, diagRunner, collector, m, active, logger)

	probers, err := buildProbers(cfg, collector)
	if err != nil {
		return fmt.Errorf("building probers: %w", err)
	}

	sink := func(r probe.Result) {
		m.RecordResult(r)
		eng.HandleResult(r)
	}
	sched := probe.NewScheduler(probers, sink, logger)

	srv := server.New(cfg.ListenAddr, m, eng.Status, logger)

	logger.Info("stakeout starting",
		"version", version,
		"commit", commit,
		"config", configPath,
		"listen_addr", cfg.ListenAddr,
		"icmp_targets", len(cfg.Probes.ICMP),
		"tcp_targets", len(cfg.Probes.TCP),
		"https_targets", len(cfg.Probes.HTTPS),
		"dns_resolvers", len(cfg.Probes.DNS.Resolvers),
		"gateway_enabled", cfg.Probes.Gateway.Enabled,
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Long-lived background components with no special shutdown ordering
	// requirement beyond "stop when ctx is done".
	var bg sync.WaitGroup
	bg.Add(1)
	go func() {
		defer bg.Done()
		collector.Run(ctx)
	}()
	bg.Add(1)
	go func() {
		defer bg.Done()
		j.RunRetention(ctx)
	}()

	// Components with a pinned shutdown order (SPEC §11): scheduler drains,
	// engine persists active, diag.Close, server graceful.
	schedulerDone := make(chan struct{})
	go func() {
		defer close(schedulerDone)
		sched.Run(ctx)
	}()

	engineDone := make(chan struct{})
	go func() {
		defer close(engineDone)
		eng.Run(ctx)
	}()

	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- srv.Run(ctx)
	}()

	<-ctx.Done()
	logger.Info("stakeout: shutdown signal received, draining")

	<-schedulerDone
	<-engineDone
	diagRunner.Close()
	serverErr := <-serverErrCh

	bg.Wait()

	if serverErr != nil {
		return fmt.Errorf("server: %w", serverErr)
	}
	logger.Info("stakeout: shutdown complete")
	return nil
}

// buildProbers constructs one Prober per configured target: the gateway
// prober (fed the netstate collector as its RouteSource), one ICMP prober
// per icmp target, one TCP prober per tcp target, one DNS prober per
// resolver, and one HTTPS prober per https target.
func buildProbers(cfg *config.Config, collector *netstate.Collector) ([]probe.Prober, error) {
	var probers []probe.Prober

	if cfg.Probes.Gateway.Enabled {
		gw, err := probe.NewGateway(collector, cfg.Probes.Gateway)
		if err != nil {
			return nil, fmt.Errorf("gateway prober: %w", err)
		}
		probers = append(probers, gw)
	}

	for _, t := range cfg.Probes.ICMP {
		p, err := probe.NewICMP(t.Name, t.Address, t.Interval, t.Timeout)
		if err != nil {
			return nil, fmt.Errorf("icmp prober %q: %w", t.Name, err)
		}
		probers = append(probers, p)
	}

	for _, t := range cfg.Probes.TCP {
		p, err := probe.NewTCP(t.Name, t.Address, t.Interval, t.Timeout)
		if err != nil {
			return nil, fmt.Errorf("tcp prober %q: %w", t.Name, err)
		}
		probers = append(probers, p)
	}

	for _, r := range cfg.Probes.DNS.Resolvers {
		p, err := probe.NewDNS(r, cfg.Probes.DNS.QueryName, cfg.Probes.DNS.QueryTypes,
			cfg.Probes.DNS.Interval, cfg.Probes.DNS.Timeout)
		if err != nil {
			return nil, fmt.Errorf("dns prober %q: %w", r.Name, err)
		}
		probers = append(probers, p)
	}

	for _, t := range cfg.Probes.HTTPS {
		p, err := probe.NewHTTPS(t)
		if err != nil {
			return nil, fmt.Errorf("https prober %q: %w", t.Name, err)
		}
		probers = append(probers, p)
	}

	return probers, nil
}

// isNonLoopbackAddr reports whether addr's host is neither "localhost" nor a
// loopback IP literal. Config validation already guarantees addr parses as
// host:port and (when allow_non_loopback is false) is loopback; this is only
// used to decide whether the startup WARN applies.
func isNonLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "localhost" {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return !ip.IsLoopback()
}

// newLogger builds the JSON slog logger written to stdout, at the level
// configured by cfg.LogLevel.
func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})
	return slog.New(handler)
}
