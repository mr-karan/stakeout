// Package diag implements the allowlisted diagnostics runner (SPEC.md §8):
// on incident open/reclassification the engine asks Runner.Capture to write
// a netstate+evidence snapshot and an mtr/traceroute report to the
// incident's directory, entirely asynchronously and without ever surfacing
// an error to the caller. Every failure is counted (FailureCounter) and
// logged; it never blocks or panics the caller.
package diag

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/netstate"
)

// SnapshotSource is implemented by *netstate.Collector.
type SnapshotSource interface {
	Snapshot() netstate.Snapshot
}

// Dirs is implemented by *journal.Journal; IncidentDir creates the
// directory if needed.
type Dirs interface {
	IncidentDir(id string) string
}

// FailureCounter is implemented by *metrics.Metrics.
type FailureCounter interface {
	IncDiagFailure(kind string)
}

// publicIPFetchTimeout bounds the public-IP GET independent of cfg.Timeout.
const publicIPFetchTimeout = 5 * time.Second

// publicIPBodyCap is the max response body read for the public-IP fetch.
const publicIPBodyCap = 256

// Runner executes bounded, allowlisted diagnostics captures. Capture is
// async (returns immediately, does the work in a goroutine); Close waits
// for any in-flight captures to finish.
type Runner struct {
	cfg    config.Diagnostics
	wan    config.WAN
	ns     SnapshotSource
	dirs   Dirs
	m      FailureCounter
	logger *slog.Logger

	httpClient *http.Client

	// rootCtx parents every capture; Close cancels it so in-flight captures
	// (most importantly a running mtr during an outage) abort within a few
	// seconds instead of pinning shutdown past Docker's kill grace period.
	rootCtx    context.Context
	cancelRoot context.CancelFunc

	wg sync.WaitGroup
}

// NewRunner builds a Runner. See SPEC.md §8.
func NewRunner(cfg config.Diagnostics, wan config.WAN, ns SnapshotSource, dirs Dirs, m FailureCounter, logger *slog.Logger) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	rootCtx, cancel := context.WithCancel(context.Background())
	return &Runner{
		cfg:        cfg,
		wan:        wan,
		ns:         ns,
		dirs:       dirs,
		m:          m,
		logger:     logger,
		httpClient: &http.Client{Timeout: publicIPFetchTimeout},
		rootCtx:    rootCtx,
		cancelRoot: cancel,
	}
}

// Capture runs one diagnostics capture for incidentID/seq in its own
// goroutine and returns immediately. done is always called exactly once,
// with the relative file names successfully written (possibly empty), even
// on refusal or total failure. seq > cfg.MaxPerIncident is refused (skipped,
// not counted as a failure).
func (r *Runner) Capture(incidentID string, seq int, ev incident.Evidence, done func([]string)) {
	if !r.cfg.Enabled {
		r.logger.Debug("diag: diagnostics disabled by config, skipping capture",
			"incident_id", incidentID, "seq", seq)
		if done != nil {
			done(nil)
		}
		return
	}
	if seq > r.cfg.MaxPerIncident {
		r.logger.Warn("diag: seq exceeds max_per_incident, skipping capture",
			"incident_id", incidentID, "seq", seq, "max_per_incident", r.cfg.MaxPerIncident)
		if done != nil {
			done(nil)
		}
		return
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		files := r.capture(incidentID, seq, ev)
		if done != nil {
			done(files)
		}
	}()
}

// Close cancels any in-flight captures and waits for them to finish. The
// cancel makes an in-flight mtr abort within its kill grace (~5s) rather
// than running out its full cfg.Timeout — during an outage a capture is
// often in flight exactly when SIGTERM arrives, and shutdown must complete
// inside Docker's stop grace period. Partial diagnostic output is better
// than a SIGKILLed process.
func (r *Runner) Close() {
	r.cancelRoot()
	r.wg.Wait()
}

// capture performs the actual work for one Capture call: a JSON snapshot
// and an mtr/traceroute text report, both under dirs.IncidentDir(incidentID).
func (r *Runner) capture(incidentID string, seq int, ev incident.Evidence) []string {
	ctx, cancel := context.WithTimeout(r.rootCtx, r.cfg.Timeout)
	defer cancel()

	dir := r.dirs.IncidentDir(incidentID)

	var files []string

	jsonName := fmt.Sprintf("diag-%d.json", seq)
	if r.writeSnapshot(ctx, filepath.Join(dir, jsonName), ev) {
		files = append(files, jsonName)
	}

	mtrName := fmt.Sprintf("diag-%d-mtr.txt", seq)
	if r.runTrace(ctx, filepath.Join(dir, mtrName)) {
		files = append(files, mtrName)
	}

	return files
}

// diagDocument is the JSON shape written to diag-<seq>.json: timestamp,
// netstate snapshot, the passed Evidence, and the public-IP result (only
// present when wan.PublicIPURL is set).
type diagDocument struct {
	Timestamp time.Time         `json:"timestamp"`
	Netstate  netstate.Snapshot `json:"netstate"`
	Evidence  incident.Evidence `json:"evidence"`
	PublicIP  *publicIPResult   `json:"public_ip,omitempty"`
}

type publicIPResult struct {
	IP    string `json:"ip,omitempty"`
	Error string `json:"error,omitempty"`
}

// writeSnapshot writes diag-<seq>.json. Returns true iff the file was
// written; any failure is counted as kind "snapshot_write".
func (r *Runner) writeSnapshot(ctx context.Context, path string, ev incident.Evidence) bool {
	doc := diagDocument{
		Timestamp: time.Now().UTC(),
		Netstate:  r.ns.Snapshot(),
		Evidence:  ev,
		PublicIP:  r.fetchPublicIP(ctx),
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		r.logger.Warn("diag: marshal snapshot failed", "path", path, "error", err)
		r.m.IncDiagFailure("snapshot_write")
		return false
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		r.logger.Warn("diag: write snapshot failed", "path", path, "error", err)
		r.m.IncDiagFailure("snapshot_write")
		return false
	}
	return true
}

// fetchPublicIP fetches wan.PublicIPURL (only when set) with its own 5s
// timeout, capping the body at 256 bytes. On any failure it returns a
// result with Error set and counts kind "public_ip"; on success returns a
// result with IP set. Returns nil entirely when no URL is configured (so
// the JSON field is omitted).
func (r *Runner) fetchPublicIP(ctx context.Context) *publicIPResult {
	if r.wan.PublicIPURL == "" {
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, publicIPFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, r.wan.PublicIPURL, nil)
	if err != nil {
		r.logger.Warn("diag: building public IP request failed", "error", err)
		r.m.IncDiagFailure("public_ip")
		return &publicIPResult{Error: err.Error()}
	}

	resp, err := r.httpClient.Do(req)
	if err != nil {
		r.logger.Warn("diag: public IP fetch failed", "url", r.wan.PublicIPURL, "error", err)
		r.m.IncDiagFailure("public_ip")
		return &publicIPResult{Error: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, publicIPBodyCap))
	if err != nil {
		r.logger.Warn("diag: reading public IP response failed", "error", err)
		r.m.IncDiagFailure("public_ip")
		return &publicIPResult{Error: err.Error()}
	}

	s := strings.TrimSpace(string(body))
	ip, err := netip.ParseAddr(s)
	if err != nil {
		r.logger.Warn("diag: public IP response did not parse as an IP", "body", s)
		r.m.IncDiagFailure("public_ip")
		return &publicIPResult{Error: fmt.Sprintf("response body did not parse as an IP: %q", s)}
	}

	return &publicIPResult{IP: ip.String()}
}

// mtrArgv/tracerouteArgv are the ONLY exec surface in the binary: fixed
// argv, no shell, target is always config-validated (an IPv4 literal) —
// never influenced by anything else at runtime.
func mtrArgv(target string) []string {
	return []string{"mtr", "-n", "-r", "-w", "-c", "5", "-m", "20", target}
}

func tracerouteArgv(target string) []string {
	return []string{"traceroute", "-n", "-w", "2", "-q", "1", "-m", "20", target}
}

// runTrace runs mtr (falling back to traceroute if mtr isn't in PATH) and
// writes its capped stdout/stderr to path. Returns true iff the file was
// written; any failure (including "neither binary found") is counted as
// kind "mtr".
func (r *Runner) runTrace(ctx context.Context, path string) bool {
	argv := mtrArgv(r.cfg.MTRTarget)
	if _, err := exec.LookPath(argv[0]); err != nil {
		argv = tracerouteArgv(r.cfg.MTRTarget)
		if _, err := exec.LookPath(argv[0]); err != nil {
			r.logger.Warn("diag: neither mtr nor traceroute found in PATH", "error", err)
			r.m.IncDiagFailure("mtr")
			return false
		}
	}

	capBytes := int64(r.cfg.MaxOutputKB) * 1024
	stdout := newLimitingWriter(capBytes)
	stderr := newLimitingWriter(capBytes)

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 5 * time.Second

	runErr := cmd.Run()

	var out strings.Builder
	out.WriteString(stdout.buf.String())
	if stderr.buf.Len() > 0 {
		out.WriteString("\n--- stderr ---\n")
		out.WriteString(stderr.buf.String())
	}
	if runErr != nil {
		fmt.Fprintf(&out, "\n--- exit ---\n%v\n", runErr)
	}

	if err := os.WriteFile(path, []byte(out.String()), 0o600); err != nil {
		r.logger.Warn("diag: writing trace output failed", "path", path, "error", err)
		r.m.IncDiagFailure("mtr")
		return false
	}

	if runErr != nil {
		// mtr/traceroute commonly "fail" (non-zero exit, or killed at the
		// capture deadline) precisely when the network is the problem —
		// that is the outage evidence we're capturing, not a diagnostics
		// subsystem failure. Log it, but don't count it against
		// stakeout_diagnostic_failures_total.
		r.logger.Warn("diag: trace command did not exit cleanly", "argv", argv, "error", runErr)
	}

	return true
}

// limitingWriter caps total bytes written at limit; once the cap is
// reached, further writes are discarded and a single "[truncated]" marker
// is appended. It always reports a full, error-free write to the caller
// (exec.Cmd's stdout/stderr copiers) regardless of truncation, so a capped
// stream never causes the child process's write to fail or block.
type limitingWriter struct {
	limit     int64
	buf       *bytes.Buffer
	truncated bool
}

func newLimitingWriter(limit int64) *limitingWriter {
	if limit < 0 {
		limit = 0
	}
	return &limitingWriter{limit: limit, buf: &bytes.Buffer{}}
}

func (w *limitingWriter) Write(p []byte) (int, error) {
	n := len(p)
	if w.truncated {
		return n, nil
	}
	remaining := w.limit - int64(w.buf.Len())
	if remaining <= 0 {
		w.buf.WriteString("[truncated]")
		w.truncated = true
		return n, nil
	}
	if int64(len(p)) > remaining {
		w.buf.Write(p[:remaining])
		w.buf.WriteString("[truncated]")
		w.truncated = true
		return n, nil
	}
	w.buf.Write(p)
	return n, nil
}
