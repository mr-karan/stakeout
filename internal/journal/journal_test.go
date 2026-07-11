package journal

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testRetention() config.Retention {
	return config.Retention{MaxAgeDays: 180, MaxTotalMB: 512}
}

func mustOpen(t *testing.T, dir string, ret config.Retention) *Journal {
	t.Helper()
	j, err := Open(dir, ret, discardLogger())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return j
}

func newIncident(id string, opened time.Time) incident.Incident {
	return incident.Incident{
		ID:             id,
		OpenedAt:       opened,
		Classification: incident.ClassificationWANOutage,
		Confidence:     incident.ConfidenceHigh,
		Evidence: incident.Evidence{
			ReasonCodes: []string{incident.ReasonWANICMPFailing},
			LinkUp:      true,
			HasRoute:    true,
		},
	}
}

func TestOpen_CreatesLayout(t *testing.T) {
	dir := t.TempDir()
	mustOpen(t, dir, testRetention())

	for _, sub := range []string{"state", "incidents"} {
		fi, err := os.Stat(filepath.Join(dir, sub))
		if err != nil {
			t.Fatalf("expected %s to exist: %v", sub, err)
		}
		if !fi.IsDir() {
			t.Fatalf("%s is not a directory", sub)
		}
	}
}

func TestActiveIncident_NoneYieldsNilNil(t *testing.T) {
	j := mustOpen(t, t.TempDir(), testRetention())
	inc, err := j.ActiveIncident()
	if err != nil {
		t.Fatalf("ActiveIncident: %v", err)
	}
	if inc != nil {
		t.Fatalf("expected nil incident, got %+v", inc)
	}
}

func TestSaveActive_RoundTrips(t *testing.T) {
	j := mustOpen(t, t.TempDir(), testRetention())
	inc := newIncident("inc-20260710-120000-aaaa", time.Now())

	if err := j.SaveActive(&inc); err != nil {
		t.Fatalf("SaveActive: %v", err)
	}

	got, err := j.ActiveIncident()
	if err != nil {
		t.Fatalf("ActiveIncident: %v", err)
	}
	if got == nil {
		t.Fatalf("expected a persisted active incident")
	}
	if got.ID != inc.ID || got.Classification != inc.Classification {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, inc)
	}
}

func TestClearActive(t *testing.T) {
	j := mustOpen(t, t.TempDir(), testRetention())
	inc := newIncident("inc-20260710-120000-aaaa", time.Now())
	if err := j.SaveActive(&inc); err != nil {
		t.Fatalf("SaveActive: %v", err)
	}
	if err := j.ClearActive(); err != nil {
		t.Fatalf("ClearActive: %v", err)
	}
	got, err := j.ActiveIncident()
	if err != nil {
		t.Fatalf("ActiveIncident: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil after ClearActive, got %+v", got)
	}
	// ClearActive must be idempotent (no error when already absent).
	if err := j.ClearActive(); err != nil {
		t.Fatalf("ClearActive (idempotent): %v", err)
	}
}

func TestAppendEvent_RoundTrips(t *testing.T) {
	dir := t.TempDir()
	j := mustOpen(t, dir, testRetention())
	id := "inc-20260710-120000-aaaa"

	events := []incident.Event{
		{Time: time.Now(), IncidentID: id, Kind: incident.EventOpened, State: incident.StateIncident},
		{Time: time.Now(), IncidentID: id, Kind: incident.EventRecovering, State: incident.StateDegraded},
		{Time: time.Now(), IncidentID: id, Kind: incident.EventClosed, State: incident.StateHealthy},
	}
	for _, ev := range events {
		if err := j.AppendEvent(ev); err != nil {
			t.Fatalf("AppendEvent: %v", err)
		}
	}

	data, err := os.ReadFile(filepath.Join(dir, "incidents", id+".jsonl"))
	if err != nil {
		t.Fatalf("reading event log: %v", err)
	}
	lines := splitNonEmptyLines(data)
	if len(lines) != len(events) {
		t.Fatalf("got %d lines, want %d", len(lines), len(events))
	}
	for i, line := range lines {
		var got incident.Event
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if got.Kind != events[i].Kind {
			t.Fatalf("line %d: kind = %q, want %q", i, got.Kind, events[i].Kind)
		}
	}
}

func TestAppendEvent_RejectsEmptyIncidentID(t *testing.T) {
	j := mustOpen(t, t.TempDir(), testRetention())
	err := j.AppendEvent(incident.Event{Kind: incident.EventOpened})
	if err == nil {
		t.Fatalf("expected an error for an event with no incident id")
	}
}

func TestIncidentDir_Creates(t *testing.T) {
	dir := t.TempDir()
	j := mustOpen(t, dir, testRetention())
	got := j.IncidentDir("inc-20260710-120000-aaaa")
	fi, err := os.Stat(got)
	if err != nil {
		t.Fatalf("expected incident dir to exist: %v", err)
	}
	if !fi.IsDir() {
		t.Fatalf("%s is not a directory", got)
	}
}

func TestCorruptActiveJSON_Quarantined(t *testing.T) {
	dir := t.TempDir()
	j := mustOpen(t, dir, testRetention())

	activePath := filepath.Join(dir, "state", "active.json")
	if err := os.WriteFile(activePath, []byte("{not valid json"), 0o644); err != nil {
		t.Fatalf("writing corrupt active.json: %v", err)
	}

	got, err := j.ActiveIncident()
	if err != nil {
		t.Fatalf("ActiveIncident should never error on corrupt state, got %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil incident for corrupt active.json, got %+v", got)
	}

	if _, err := os.Stat(activePath + ".corrupt"); err != nil {
		t.Fatalf("expected active.json to be quarantined: %v", err)
	}
	if _, err := os.Stat(activePath); !os.IsNotExist(err) {
		t.Fatalf("expected active.json to be gone after quarantine, stat err = %v", err)
	}

	// Journal must keep working after this (no crash-loop).
	inc := newIncident("inc-20260710-130000-bbbb", time.Now())
	if err := j.SaveActive(&inc); err != nil {
		t.Fatalf("SaveActive after quarantine: %v", err)
	}
}

func TestRecentIncidents_NewestFirstWithActive(t *testing.T) {
	j := mustOpen(t, t.TempDir(), testRetention())
	now := time.Now()

	older := newIncident("inc-20260710-100000-1111", now.Add(-3*time.Hour))
	closedAt1 := now.Add(-2 * time.Hour)
	older.ClosedAt = &closedAt1
	newer := newIncident("inc-20260710-110000-2222", now.Add(-2*time.Hour))
	closedAt2 := now.Add(-1 * time.Hour)
	newer.ClosedAt = &closedAt2

	if err := j.AppendClosed(older); err != nil {
		t.Fatalf("AppendClosed(older): %v", err)
	}
	if err := j.AppendClosed(newer); err != nil {
		t.Fatalf("AppendClosed(newer): %v", err)
	}

	active := newIncident("inc-20260710-120000-3333", now)
	if err := j.SaveActive(&active); err != nil {
		t.Fatalf("SaveActive: %v", err)
	}

	got := j.RecentIncidents(20)
	if len(got) != 3 {
		t.Fatalf("got %d incidents, want 3: %+v", len(got), got)
	}
	wantOrder := []string{active.ID, newer.ID, older.ID}
	for i, id := range wantOrder {
		if got[i].ID != id {
			t.Fatalf("position %d: got %s, want %s (order: %v)", i, got[i].ID, id, idsOf(got))
		}
	}

	// n caps the result.
	capped := j.RecentIncidents(1)
	if len(capped) != 1 || capped[0].ID != active.ID {
		t.Fatalf("RecentIncidents(1) = %+v, want just the active incident", capped)
	}
}

func idsOf(list []incident.Incident) []string {
	ids := make([]string, len(list))
	for i, inc := range list {
		ids[i] = inc.ID
	}
	return ids
}

func TestPrune_ByAge(t *testing.T) {
	dir := t.TempDir()
	ret := config.Retention{MaxAgeDays: 1, MaxTotalMB: 512}
	j := mustOpen(t, dir, ret)
	now := time.Now()

	old := newIncident("inc-old-0000", now.Add(-10*24*time.Hour))
	oldClosed := now.Add(-9 * 24 * time.Hour)
	old.ClosedAt = &oldClosed
	fresh := newIncident("inc-fresh-0000", now.Add(-1*time.Hour))
	freshClosed := now.Add(-30 * time.Minute)
	fresh.ClosedAt = &freshClosed

	if err := j.AppendEvent(incident.Event{Time: now, IncidentID: old.ID, Kind: incident.EventOpened}); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendEvent(incident.Event{Time: now, IncidentID: fresh.ID, Kind: incident.EventOpened}); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendClosed(old); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendClosed(fresh); err != nil {
		t.Fatal(err)
	}

	if err := j.Prune(context.Background()); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	if _, err := os.Stat(j.eventPath(old.ID)); !os.IsNotExist(err) {
		t.Fatalf("expected old incident's event log to be pruned, stat err = %v", err)
	}
	if _, err := os.Stat(j.eventPath(fresh.ID)); err != nil {
		t.Fatalf("fresh incident's event log should survive: %v", err)
	}

	remaining := j.readClosed()
	if len(remaining) != 1 || remaining[0].ID != fresh.ID {
		t.Fatalf("closed.jsonl after prune = %+v, want only %s", remaining, fresh.ID)
	}
}

func TestPrune_BySize(t *testing.T) {
	dir := t.TempDir()
	// A tiny cap so a handful of incidents with padded event logs exceed it.
	ret := config.Retention{MaxAgeDays: 180, MaxTotalMB: 1}
	j := mustOpen(t, dir, ret)
	now := time.Now()

	pad := make([]byte, 200*1024) // 200KiB of padding per incident
	for i := range pad {
		pad[i] = 'x'
	}

	var ids []string
	for i := 0; i < 8; i++ {
		id := "inc-size-" + string(rune('a'+i))
		ids = append(ids, id)
		inc := newIncident(id, now.Add(time.Duration(i)*time.Minute)) // oldest first
		closedAt := now.Add(time.Duration(i) * time.Minute)
		inc.ClosedAt = &closedAt
		// The padding lives in the incident's own event log (what Prune's
		// size accounting actually measures), not in the closed.jsonl
		// summary line.
		bigEvidence := incident.Evidence{Note: string(pad)}
		if err := j.AppendEvent(incident.Event{Time: now, IncidentID: id, Kind: incident.EventOpened, Evidence: &bigEvidence}); err != nil {
			t.Fatal(err)
		}
		if err := j.AppendClosed(inc); err != nil {
			t.Fatal(err)
		}
	}

	if err := j.Prune(context.Background()); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	remaining := j.readClosed()
	if len(remaining) >= 8 {
		t.Fatalf("expected prune-by-size to remove some incidents, still have %d", len(remaining))
	}
	// Oldest-first: the earliest incidents should be the ones gone.
	if len(remaining) > 0 && remaining[0].ID == ids[0] {
		t.Fatalf("expected the oldest incident %s to be pruned first, but it survived: %v", ids[0], idsOf(remaining))
	}
	total := j.totalSize(remaining)
	maxBytes := int64(ret.MaxTotalMB) * 1024 * 1024
	if total > maxBytes {
		t.Fatalf("total size %d still exceeds cap %d after prune", total, maxBytes)
	}
}

func TestPrune_NeverDeletesActive(t *testing.T) {
	dir := t.TempDir()
	ret := config.Retention{MaxAgeDays: 1, MaxTotalMB: 1}
	j := mustOpen(t, dir, ret)
	now := time.Now()

	active := newIncident("inc-active-0000", now.Add(-100*24*time.Hour)) // very old, huge padding
	pad := make([]byte, 2*1024*1024)
	active.Evidence.Note = string(pad)
	if err := j.SaveActive(&active); err != nil {
		t.Fatalf("SaveActive: %v", err)
	}
	if err := j.AppendEvent(incident.Event{Time: now, IncidentID: active.ID, Kind: incident.EventOpened}); err != nil {
		t.Fatal(err)
	}

	// AppendClosed is never called for an active incident in production,
	// but closed.jsonl might still reference it if a crash happened right
	// at close time; simulate that edge case too.
	if err := j.AppendClosed(active); err != nil {
		t.Fatal(err)
	}

	if err := j.Prune(context.Background()); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	if _, err := os.Stat(j.eventPath(active.ID)); err != nil {
		t.Fatalf("active incident's event log must survive prune: %v", err)
	}
	got, err := j.ActiveIncident()
	if err != nil {
		t.Fatalf("ActiveIncident: %v", err)
	}
	if got == nil || got.ID != active.ID {
		t.Fatalf("active incident must survive prune, got %+v", got)
	}
}

func TestOpenActiveIncident_RestartRecovery(t *testing.T) {
	dir := t.TempDir()
	ret := testRetention()

	j1 := mustOpen(t, dir, ret)
	inc := newIncident("inc-20260710-120000-aaaa", time.Now())
	if err := j1.SaveActive(&inc); err != nil {
		t.Fatalf("SaveActive: %v", err)
	}

	// Simulate a process restart: a fresh Journal over the same dataDir.
	j2 := mustOpen(t, dir, ret)
	got, err := j2.ActiveIncident()
	if err != nil {
		t.Fatalf("ActiveIncident after restart: %v", err)
	}
	if got == nil || got.ID != inc.ID {
		t.Fatalf("expected the active incident to survive a restart, got %+v", got)
	}
}

func TestRunRetention_PrunesOnStartAndStopsOnCancel(t *testing.T) {
	dir := t.TempDir()
	ret := config.Retention{MaxAgeDays: 1, MaxTotalMB: 512}
	j := mustOpen(t, dir, ret)
	now := time.Now()

	old := newIncident("inc-old-run-0000", now.Add(-10*24*time.Hour))
	oldClosed := now.Add(-9 * 24 * time.Hour)
	old.ClosedAt = &oldClosed
	if err := j.AppendEvent(incident.Event{Time: now, IncidentID: old.ID, Kind: incident.EventOpened}); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendClosed(old); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		j.RunRetention(ctx)
		close(done)
	}()

	// The initial prune runs synchronously before the ticker loop, but
	// RunRetention itself is async — poll briefly for its effect.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(j.eventPath(old.ID)); os.IsNotExist(err) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(j.eventPath(old.ID)); !os.IsNotExist(err) {
		t.Fatalf("expected the initial prune to have removed the old incident")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunRetention did not return after ctx cancellation")
	}
}

func splitNonEmptyLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			if i > start {
				lines = append(lines, data[start:i])
			}
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}
