package diag

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/netstate"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// --- fakes -------------------------------------------------------------

type fakeSnapshotSource struct{ snap netstate.Snapshot }

func (f fakeSnapshotSource) Snapshot() netstate.Snapshot { return f.snap }

type fakeDirs struct{ root string }

func (f fakeDirs) IncidentDir(id string) string {
	dir := filepath.Join(f.root, id)
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// blockedDirs returns paths rooted under a plain file, so any attempt to
// create/write inside them fails with ENOTDIR — used to force write
// failures deterministically.
type blockedDirs struct{ blockerFile string }

func (b blockedDirs) IncidentDir(id string) string {
	return filepath.Join(b.blockerFile, id)
}

type fakeFailureCounter struct {
	mu     sync.Mutex
	counts map[string]int
}

func newFakeFailureCounter() *fakeFailureCounter {
	return &fakeFailureCounter{counts: map[string]int{}}
}

func (f *fakeFailureCounter) IncDiagFailure(kind string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts[kind]++
}

func (f *fakeFailureCounter) get(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[kind]
}

func (f *fakeFailureCounter) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, v := range f.counts {
		n += v
	}
	return n
}

// --- helpers -------------------------------------------------------------

func writeFakeBin(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, name)
	full := "#!/bin/sh\n" + body
	if err := os.WriteFile(path, []byte(full), 0o755); err != nil {
		t.Fatal(err)
	}
}

func doCapture(t *testing.T, r *Runner, incidentID string, seq int, ev incident.Evidence) []string {
	t.Helper()
	doneCh := make(chan []string, 1)
	r.Capture(incidentID, seq, ev, func(files []string) { doneCh <- files })
	select {
	case files := <-doneCh:
		return files
	case <-time.After(10 * time.Second):
		t.Fatal("Capture did not call done in time")
		return nil
	}
}

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func readDiagJSON(t *testing.T, path string) diagDocument {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc diagDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func baseCfg() config.Diagnostics {
	return config.Diagnostics{
		Enabled:        true,
		MTRTarget:      "203.0.113.9",
		MaxPerIncident: 3,
		Timeout:        5 * time.Second,
		MaxOutputKB:    256,
	}
}

// --- tests -----------------------------------------------------------

func TestCapture_AllowlistArgv_MTR(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	cfg := baseCfg()
	r := NewRunner(cfg, config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())
	defer r.Close()

	files := doCapture(t, r, "inc-argv", 1, incident.Evidence{})
	if !containsStr(files, "diag-1-mtr.txt") {
		t.Fatalf("files = %v, want diag-1-mtr.txt present", files)
	}

	data, err := os.ReadFile(filepath.Join(dataDir, "inc-argv", "diag-1-mtr.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ARG:-n", "ARG:-r", "ARG:-w", "ARG:-c", "ARG:5", "ARG:-m", "ARG:20", "ARG:203.0.113.9"}
	got := strings.Split(strings.TrimSpace(string(data)), "\n")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("argv captured = %v, want %v", got, want)
	}
}

func TestCapture_FallbackToTraceroute_WhenMTRMissing(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "traceroute", "for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	cfg := baseCfg()
	r := NewRunner(cfg, config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())
	defer r.Close()

	files := doCapture(t, r, "inc-fallback", 1, incident.Evidence{})
	if !containsStr(files, "diag-1-mtr.txt") {
		t.Fatalf("files = %v, want diag-1-mtr.txt present", files)
	}

	data, err := os.ReadFile(filepath.Join(dataDir, "inc-fallback", "diag-1-mtr.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ARG:-n", "ARG:-w", "ARG:2", "ARG:-q", "ARG:1", "ARG:-m", "ARG:20", "ARG:203.0.113.9"}
	got := strings.Split(strings.TrimSpace(string(data)), "\n")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("argv captured = %v, want %v", got, want)
	}
}

func TestCapture_ArgvNeverShellInterpreted(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	malicious := "203.0.113.9; touch /tmp/stakeout-diag-test-should-not-exist"
	cfg := baseCfg()
	cfg.MTRTarget = malicious
	r := NewRunner(cfg, config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())
	defer r.Close()

	doCapture(t, r, "inc-injection", 1, incident.Evidence{})

	data, err := os.ReadFile(filepath.Join(dataDir, "inc-injection", "diag-1-mtr.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	last := lines[len(lines)-1]
	want := "ARG:" + malicious
	if last != want {
		t.Errorf("target arg captured = %q, want %q (must remain one literal argv element, never shell-split)", last, want)
	}
	if _, err := os.Stat("/tmp/stakeout-diag-test-should-not-exist"); err == nil {
		t.Error("shell metacharacters in target were executed — allowlist is broken")
	}
}

func TestCapture_OutputTruncation(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "i=0\nwhile [ $i -lt 200 ]; do\n  echo \"0123456789012345678901234567890123456789\"\n  i=$((i+1))\ndone\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	cfg := baseCfg()
	cfg.MaxOutputKB = 1 // ~8KB of output capped to 1KB
	r := NewRunner(cfg, config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())
	defer r.Close()

	doCapture(t, r, "inc-trunc", 1, incident.Evidence{})

	data, err := os.ReadFile(filepath.Join(dataDir, "inc-trunc", "diag-1-mtr.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "[truncated]") {
		t.Errorf("expected truncation marker in output, got %d bytes: %q", len(data), string(data))
	}
	if len(data) > 1024+len("[truncated]")+256 { // slack for stderr/exit sections
		t.Errorf("output not capped as expected: %d bytes", len(data))
	}
}

func TestCapture_TimeoutKillsProcess(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "sleep 5\necho done\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	cfg := baseCfg()
	cfg.Timeout = 300 * time.Millisecond
	r := NewRunner(cfg, config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())
	defer r.Close()

	start := time.Now()
	doCapture(t, r, "inc-timeout", 1, incident.Evidence{})
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Errorf("Capture took %v, expected the timed-out process to be killed quickly (cfg.Timeout=300ms)", elapsed)
	}
}

func TestCapture_SeqExceedsMaxRefused(t *testing.T) {
	dataDir := t.TempDir()
	fc := newFakeFailureCounter()
	cfg := baseCfg()
	cfg.MaxPerIncident = 2
	r := NewRunner(cfg, config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, fc, testLogger())
	defer r.Close()

	files := doCapture(t, r, "inc-seq", 3, incident.Evidence{})
	if len(files) != 0 {
		t.Errorf("expected no files for a refused capture, got %v", files)
	}
	if fc.total() != 0 {
		t.Errorf("expected no failure counted for a refused (skipped, not failed) capture, got %v", fc.counts)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "inc-seq")); !os.IsNotExist(err) {
		t.Errorf("expected incident dir untouched for a refused capture")
	}
}

func TestCapture_PublicIPFetch_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42\n"))
	}))
	defer srv.Close()

	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "true\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	fc := newFakeFailureCounter()
	r := NewRunner(baseCfg(), config.WAN{PublicIPURL: srv.URL}, fakeSnapshotSource{}, fakeDirs{dataDir}, fc, testLogger())
	defer r.Close()

	doCapture(t, r, "inc-pubip", 1, incident.Evidence{})

	doc := readDiagJSON(t, filepath.Join(dataDir, "inc-pubip", "diag-1.json"))
	if doc.PublicIP == nil || doc.PublicIP.IP != "203.0.113.42" {
		t.Errorf("public IP result = %+v, want IP 203.0.113.42", doc.PublicIP)
	}
	if fc.total() != 0 {
		t.Errorf("unexpected failures counted: %v", fc.counts)
	}
}

func TestCapture_PublicIPFetch_InvalidBodyRecordsErrorAndCounts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = w.Write([]byte("<html>not an ip</html>"))
	}))
	defer srv.Close()

	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "true\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	fc := newFakeFailureCounter()
	r := NewRunner(baseCfg(), config.WAN{PublicIPURL: srv.URL}, fakeSnapshotSource{}, fakeDirs{dataDir}, fc, testLogger())
	defer r.Close()

	doCapture(t, r, "inc-badip", 1, incident.Evidence{})

	doc := readDiagJSON(t, filepath.Join(dataDir, "inc-badip", "diag-1.json"))
	if doc.PublicIP == nil || doc.PublicIP.Error == "" || doc.PublicIP.IP != "" {
		t.Errorf("expected public IP error recorded, got %+v", doc.PublicIP)
	}
	if fc.get("public_ip") != 1 {
		t.Errorf("expected exactly one public_ip failure counted, got %d", fc.get("public_ip"))
	}
}

func TestCapture_NoPublicIPURL_FieldOmitted(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "true\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	r := NewRunner(baseCfg(), config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())
	defer r.Close()

	doCapture(t, r, "inc-nopub", 1, incident.Evidence{})

	raw, err := os.ReadFile(filepath.Join(dataDir, "inc-nopub", "diag-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "public_ip") {
		t.Errorf("expected public_ip key omitted when wan.public_ip_url is unset, got: %s", raw)
	}
}

func TestCapture_NeitherBinaryFound_CountsMTRFailureButStillWritesSnapshot(t *testing.T) {
	emptyBinDir := t.TempDir()
	t.Setenv("PATH", emptyBinDir)

	dataDir := t.TempDir()
	fc := newFakeFailureCounter()
	r := NewRunner(baseCfg(), config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, fc, testLogger())
	defer r.Close()

	files := doCapture(t, r, "inc-nobin", 1, incident.Evidence{})
	if !containsStr(files, "diag-1.json") {
		t.Errorf("expected snapshot json still written, got %v", files)
	}
	if containsStr(files, "diag-1-mtr.txt") {
		t.Errorf("expected no mtr file when no binary is found, got %v", files)
	}
	if fc.get("mtr") != 1 {
		t.Errorf("expected exactly one mtr failure counted, got %d", fc.get("mtr"))
	}
}

func TestCapture_WriteFailures_CountedNotRaised_DoneAlwaysCalled(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "echo hello\n")
	t.Setenv("PATH", binDir)

	root := t.TempDir()
	blocker := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	fc := newFakeFailureCounter()
	r := NewRunner(baseCfg(), config.WAN{}, fakeSnapshotSource{}, blockedDirs{blocker}, fc, testLogger())
	defer r.Close()

	files := doCapture(t, r, "child-id", 1, incident.Evidence{})
	if len(files) != 0 {
		t.Errorf("expected no files written when the incident dir path is unusable, got %v", files)
	}
	if fc.get("snapshot_write") != 1 {
		t.Errorf("expected exactly one snapshot_write failure, got %d", fc.get("snapshot_write"))
	}
	if fc.get("mtr") != 1 {
		t.Errorf("expected exactly one mtr failure (write failed), got %d", fc.get("mtr"))
	}
}

func TestCapture_EvidenceAndNetstateRoundTrip(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "true\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	snap := netstate.Snapshot{Interface: "eth0", HasRoute: true, CarrierUp: true, RxBytes: 123}
	ev := incident.Evidence{ReasonCodes: []string{"gateway_failing"}, LinkUp: true, HasRoute: true, Note: "test"}

	r := NewRunner(baseCfg(), config.WAN{}, fakeSnapshotSource{snap: snap}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())
	defer r.Close()

	doCapture(t, r, "inc-roundtrip", 1, ev)

	doc := readDiagJSON(t, filepath.Join(dataDir, "inc-roundtrip", "diag-1.json"))
	if doc.Netstate.Interface != "eth0" || doc.Netstate.RxBytes != 123 {
		t.Errorf("netstate round-trip mismatch: %+v", doc.Netstate)
	}
	if len(doc.Evidence.ReasonCodes) != 1 || doc.Evidence.ReasonCodes[0] != "gateway_failing" || doc.Evidence.Note != "test" {
		t.Errorf("evidence round-trip mismatch: %+v", doc.Evidence)
	}
}

func TestClose_WaitsForInFlightCapture(t *testing.T) {
	// Close aborts in-flight work via context cancel, but it must still
	// WAIT for the capture goroutine (and its done callback) to finish
	// before returning — no goroutine may outlive Close.
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "PATH=/usr/bin:/bin\nsleep 0.2\necho done\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	r := NewRunner(baseCfg(), config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())

	doneCh := make(chan struct{})
	r.Capture("inc-close", 1, incident.Evidence{}, func([]string) { close(doneCh) })
	r.Close()
	select {
	case <-doneCh:
	default:
		t.Error("Close returned before the in-flight capture's done callback fired")
	}
}

func TestCapture_DisabledByConfig_SkipsEverything(t *testing.T) {
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "mtr", "echo should-not-run\n")
	t.Setenv("PATH", binDir)

	dataDir := t.TempDir()
	cfg := baseCfg()
	cfg.Enabled = false
	fc := newFakeFailureCounter()
	r := NewRunner(cfg, config.WAN{PublicIPURL: "https://127.0.0.1:1/ip"}, fakeSnapshotSource{}, fakeDirs{dataDir}, fc, testLogger())
	defer r.Close()

	files := doCapture(t, r, "inc-disabled", 1, incident.Evidence{})
	if len(files) != 0 {
		t.Fatalf("files = %v, want none when diagnostics disabled", files)
	}
	if entries, err := os.ReadDir(filepath.Join(dataDir, "inc-disabled")); err == nil && len(entries) > 0 {
		t.Fatalf("incident dir has %d entries, want none", len(entries))
	}
	if got := fc.total(); got != 0 {
		t.Fatalf("failure count = %d, want 0 (disabled is a skip, not a failure)", got)
	}
}

func TestClose_CancelsInFlightCapture(t *testing.T) {
	binDir := t.TempDir()
	dataDir := t.TempDir()
	// The fake mtr writes a marker file, then sleeps far longer than any
	// acceptable shutdown; only Close's context cancel can end it early.
	marker := filepath.Join(dataDir, "started")
	writeFakeBin(t, binDir, "mtr", "PATH=/usr/bin:/bin\ntouch "+marker+"\nsleep 60\n")
	t.Setenv("PATH", binDir)

	cfg := baseCfg()
	cfg.Timeout = 50 * time.Second // NOT the mechanism under test
	r := NewRunner(cfg, config.WAN{}, fakeSnapshotSource{}, fakeDirs{dataDir}, newFakeFailureCounter(), testLogger())

	done := make(chan struct{})
	r.Capture("inc-cancel", 1, incident.Evidence{}, func([]string) { close(done) })

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fake mtr never started")
		}
		time.Sleep(20 * time.Millisecond)
	}

	start := time.Now()
	r.Close()
	elapsed := time.Since(start)
	// Kill grace is WaitDelay (5s); anything close to cfg.Timeout means the
	// cancel did not propagate.
	if elapsed > 15*time.Second {
		t.Fatalf("Close took %v, want fast abort via context cancel", elapsed)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("done callback never fired after Close")
	}
}
