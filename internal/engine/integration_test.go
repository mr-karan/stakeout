package engine

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/journal"
	"github.com/mr-karan/stakeout/internal/netstate"
)

// TestIntegration_FullLifecycle_OpenDiagnoseRecoverClose drives a full
// open->diagnose->recover->close incident lifecycle through the REAL
// engine and REAL journal (t.TempDir()), with a fake diag runner standing
// in for *diag.Runner (per SPEC §13's integration bullet).
func TestIntegration_FullLifecycle_OpenDiagnoseRecoverClose(t *testing.T) {
	dir := t.TempDir()
	j, err := journal.Open(dir, config.Retention{MaxAgeDays: 180, MaxTotalMB: 512}, discardLogger())
	if err != nil {
		t.Fatalf("journal.Open: %v", err)
	}

	diag := &fakeDiagRunner{}
	ns := &fakeNetState{}
	ns.set(netstate.Snapshot{CarrierUp: true, HasRoute: true})
	m := fakeMetrics{}
	clock := &fakeClock{t: time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)}

	eng := New(testIncidentsCfg(), config.WAN{}, testResolvedConfig(), j, diag, ns, m, nil, discardLogger())
	eng.now = clock.now

	id := openWANOutage(t, eng, clock)
	diag.wait() // let the opened incident's diagnostics_captured event land first

	recoverAllTargets(eng, clock)
	clock.advance(eng.cfg.EvaluationInterval)
	eng.evaluate(clock.now()) // recovering
	clock.advance(eng.cfg.CloseAfter + eng.cfg.EvaluationInterval)
	eng.evaluate(clock.now()) // closed
	diag.wait()

	if got := activeID(eng); got != "" {
		t.Fatalf("expected the incident to be closed, still active: %s", got)
	}

	// Exactly one incident jsonl file (besides closed.jsonl).
	entries, err := os.ReadDir(filepath.Join(dir, "incidents"))
	if err != nil {
		t.Fatalf("reading incidents dir: %v", err)
	}
	var jsonlFiles []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".jsonl" && e.Name() != "closed.jsonl" {
			jsonlFiles = append(jsonlFiles, e.Name())
		}
	}
	if len(jsonlFiles) != 1 {
		t.Fatalf("expected exactly one incident jsonl file, got %v", jsonlFiles)
	}
	if jsonlFiles[0] != id+".jsonl" {
		t.Fatalf("incident file = %s, want %s.jsonl", jsonlFiles[0], id)
	}

	// Exact event-kind sequence.
	events := readEventsFile(t, filepath.Join(dir, "incidents", jsonlFiles[0]))
	var kinds []incident.EventKind
	for _, ev := range events {
		kinds = append(kinds, ev.Kind)
	}
	want := []incident.EventKind{
		incident.EventOpened,
		incident.EventDiagnosticsCaptured,
		incident.EventRecovering,
		incident.EventClosed,
	}
	if !kindsEqual(kinds, want) {
		t.Fatalf("event sequence = %v, want %v", kinds, want)
	}

	// Journal state after close: active.json gone, one closed summary.
	active, err := j.ActiveIncident()
	if err != nil {
		t.Fatalf("ActiveIncident: %v", err)
	}
	if active != nil {
		t.Fatalf("expected no active incident after close, got %+v", active)
	}
	recent := j.RecentIncidents(20)
	if len(recent) != 1 || recent[0].ID != id {
		t.Fatalf("RecentIncidents = %+v, want just %s", recent, id)
	}
}

// TestIntegration_RestartResume_SameID exercises the restart path through
// the real journal: an engine opens an incident, a "new" engine is
// constructed from journal.ActiveIncident() (as main.go does at boot), and
// it must resume the exact same incident ID.
func TestIntegration_RestartResume_SameID(t *testing.T) {
	dir := t.TempDir()
	j, err := journal.Open(dir, config.Retention{MaxAgeDays: 180, MaxTotalMB: 512}, discardLogger())
	if err != nil {
		t.Fatalf("journal.Open: %v", err)
	}

	diag := &fakeDiagRunner{}
	ns := &fakeNetState{}
	ns.set(netstate.Snapshot{CarrierUp: true, HasRoute: true})
	m := fakeMetrics{}
	clock := &fakeClock{t: time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)}

	eng1 := New(testIncidentsCfg(), config.WAN{}, testResolvedConfig(), j, diag, ns, m, nil, discardLogger())
	eng1.now = clock.now
	id := openWANOutage(t, eng1, clock)
	diag.wait()

	// Simulate a process restart: read the active incident back from the
	// real journal (as main.go's wiring does) and build a fresh engine
	// from it — never minting a new ID.
	activeAfterRestart, err := j.ActiveIncident()
	if err != nil {
		t.Fatalf("ActiveIncident: %v", err)
	}
	if activeAfterRestart == nil || activeAfterRestart.ID != id {
		t.Fatalf("expected the active incident to be persisted, got %+v", activeAfterRestart)
	}

	clock2 := &fakeClock{t: clock.now().Add(1 * time.Minute)}
	ns2 := &fakeNetState{}
	ns2.set(netstate.Snapshot{CarrierUp: true, HasRoute: true})
	diag2 := &fakeDiagRunner{}
	eng2 := New(testIncidentsCfg(), config.WAN{}, testResolvedConfig(), j, diag2, ns2, m, activeAfterRestart, discardLogger())
	eng2.now = clock2.now

	if got := activeID(eng2); got != id {
		t.Fatalf("resumed engine's incident ID = %s, want %s", got, id)
	}
	events := readEventsFile(t, filepath.Join(dir, "incidents", id+".jsonl"))
	if !hasEventKind(events, incident.EventResumedAfterRestart) {
		t.Fatalf("expected a resumed_after_restart event in the journal, got %+v", events)
	}

	// Must not close before close_after of fresh uptime, even though the
	// post-restart window is empty and looks healthy.
	clock2.advance(1 * time.Second)
	eng2.evaluate(clock2.now())
	if got := activeID(eng2); got != id {
		t.Fatalf("incident closed too early after restart: %s", got)
	}
}

func readEventsFile(t *testing.T, path string) []incident.Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer f.Close()

	var events []incident.Event
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev incident.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("unmarshaling event: %v", err)
		}
		events = append(events, ev)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scanning %s: %v", path, err)
	}
	return events
}

func kindsEqual(a, b []incident.EventKind) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
