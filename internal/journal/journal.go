// Package journal is stakeout's durable incident journal: an atomically
// updated "active incident" snapshot plus append-only per-incident event
// logs, with age/size-bounded retention. See SPEC.md §7.
//
// One documented deviation from the SPEC §7 method list: that list has no
// writer for incidents/closed.jsonl (the file RecentIncidents reads back).
// The engine is the only caller that knows an incident just closed, so this
// package adds one explicit method, AppendClosed, for it to call at close
// time. Journal itself stays "dumb" — it never inspects event kinds to
// decide when to write a closed-incident summary.
package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
)

// Journal is the durable incident journal rooted at dataDir. See SPEC.md §7
// for the exact on-disk layout.
type Journal struct {
	dataDir string
	ret     config.Retention
	logger  *slog.Logger

	// mu serializes writes to active.json and closed.jsonl (both files can
	// be touched by the engine's Run goroutine and by RunRetention's
	// background prune concurrently). Per-incident <id>.jsonl files are
	// append-only and only ever written by the engine's single evaluation
	// goroutine, so they don't need mu.
	mu sync.Mutex
}

// Open creates the journal's directory layout (0750) under dataDir and
// returns a ready-to-use Journal. It never touches active.json.
func Open(dataDir string, ret config.Retention, logger *slog.Logger) (*Journal, error) {
	if logger == nil {
		logger = slog.Default()
	}
	j := &Journal{dataDir: dataDir, ret: ret, logger: logger}
	for _, dir := range []string{j.stateDir(), j.incidentsDir()} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("journal: creating %s: %w", dir, err)
		}
	}
	return j, nil
}

func (j *Journal) stateDir() string     { return filepath.Join(j.dataDir, "state") }
func (j *Journal) incidentsDir() string { return filepath.Join(j.dataDir, "incidents") }
func (j *Journal) activePath() string   { return filepath.Join(j.stateDir(), "active.json") }
func (j *Journal) closedPath() string   { return filepath.Join(j.incidentsDir(), "closed.jsonl") }
func (j *Journal) eventPath(id string) string {
	return filepath.Join(j.incidentsDir(), id+".jsonl")
}

// IncidentDir returns (creating it if necessary) the directory diagnostics
// captures for incident id are written into.
func (j *Journal) IncidentDir(id string) string {
	dir := filepath.Join(j.incidentsDir(), id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		j.logger.Error("journal: creating incident directory", "incident_id", id, "err", err)
	}
	return dir
}

// ActiveIncident returns the persisted active incident, or (nil, nil) when
// there is none. A corrupt active.json is logged, quarantined by renaming to
// active.json.corrupt, and treated as "no active incident" — stakeout must
// never crash-loop on bad on-disk state.
func (j *Journal) ActiveIncident() (*incident.Incident, error) {
	path := j.activePath()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("journal: reading %s: %w", path, err)
	}

	var inc incident.Incident
	if err := json.Unmarshal(data, &inc); err != nil {
		j.logger.Error("journal: corrupt active.json, quarantining", "err", err)
		corrupt := path + ".corrupt"
		if rerr := os.Rename(path, corrupt); rerr != nil {
			j.logger.Error("journal: renaming corrupt active.json", "err", rerr)
		}
		return nil, nil
	}
	return &inc, nil
}

// SaveActive atomically persists inc as the active incident (temp file +
// fsync + rename).
func (j *Journal) SaveActive(inc *incident.Incident) error {
	data, err := json.Marshal(inc)
	if err != nil {
		return fmt.Errorf("journal: marshaling active incident: %w", err)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return writeFileAtomic(j.activePath(), data)
}

// ClearActive removes the persisted active incident, if any.
func (j *Journal) ClearActive() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := os.Remove(j.activePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("journal: clearing active incident: %w", err)
	}
	return nil
}

// AppendEvent appends one JSON-encoded line to ev.IncidentID's event log
// (O_APPEND + fsync).
func (j *Journal) AppendEvent(ev incident.Event) error {
	if ev.IncidentID == "" {
		return fmt.Errorf("journal: AppendEvent: empty incident id")
	}
	return appendLine(j.eventPath(ev.IncidentID), ev)
}

// AppendClosed writes one summary line for inc to closed.jsonl. Callers
// (the engine) call this exactly once, when an incident transitions to
// closed — see the package doc comment for why this method exists.
func (j *Journal) AppendClosed(inc incident.Incident) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return appendLine(j.closedPath(), inc)
}

// RecentIncidents returns up to n incidents, newest first: the active
// incident (if any) followed by closed incidents from closed.jsonl in
// reverse append order.
func (j *Journal) RecentIncidents(n int) []incident.Incident {
	if n <= 0 {
		return nil
	}
	var out []incident.Incident
	if active, err := j.ActiveIncident(); err != nil {
		j.logger.Error("journal: RecentIncidents: reading active incident", "err", err)
	} else if active != nil {
		out = append(out, *active)
	}

	closed := j.readClosed()
	for i := len(closed) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, closed[i])
	}
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// readClosed returns closed.jsonl's incidents in append order (oldest
// first). Corrupt lines are logged and skipped, never fatal.
func (j *Journal) readClosed() []incident.Incident {
	data, err := os.ReadFile(j.closedPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			j.logger.Error("journal: reading closed.jsonl", "err", err)
		}
		return nil
	}
	var out []incident.Incident
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var inc incident.Incident
		if err := json.Unmarshal(line, &inc); err != nil {
			j.logger.Warn("journal: skipping corrupt closed.jsonl line", "err", err)
			continue
		}
		out = append(out, inc)
	}
	return out
}

// Prune deletes incident data older than ret.MaxAgeDays, then — if the
// journal is still over ret.MaxTotalMB — deletes the oldest remaining
// incidents until it is not. The active incident is never touched.
// closed.jsonl is rewritten to match what survives.
func (j *Journal) Prune(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	closed := j.readClosed()

	activeID := ""
	if active, err := j.ActiveIncident(); err != nil {
		j.logger.Error("journal: prune: reading active incident", "err", err)
	} else if active != nil {
		activeID = active.ID
	}

	maxAge := time.Duration(j.ret.MaxAgeDays) * 24 * time.Hour
	now := time.Now()

	kept := make([]incident.Incident, 0, len(closed))
	for _, inc := range closed {
		if inc.ID == activeID {
			kept = append(kept, inc)
			continue
		}
		if inc.ClosedAt != nil && now.Sub(*inc.ClosedAt) > maxAge {
			j.deleteIncidentFiles(inc.ID)
			continue
		}
		kept = append(kept, inc)
	}

	sort.Slice(kept, func(i, k int) bool { return kept[i].OpenedAt.Before(kept[k].OpenedAt) })

	maxBytes := int64(j.ret.MaxTotalMB) * 1024 * 1024
	for j.totalSize(kept) > maxBytes && len(kept) > 0 {
		idx := 0
		if kept[idx].ID == activeID {
			if len(kept) == 1 {
				break // only the active incident is left; never delete it
			}
			idx = 1
		}
		j.deleteIncidentFiles(kept[idx].ID)
		kept = append(kept[:idx], kept[idx+1:]...)
	}

	return j.writeClosed(kept)
}

// RunRetention prunes once immediately, then every 12h until ctx is done.
func (j *Journal) RunRetention(ctx context.Context) {
	if err := j.Prune(ctx); err != nil {
		j.logger.Error("journal: initial prune failed", "err", err)
	}
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := j.Prune(ctx); err != nil {
				j.logger.Error("journal: prune failed", "err", err)
			}
		}
	}
}

func (j *Journal) deleteIncidentFiles(id string) {
	if err := os.Remove(j.eventPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		j.logger.Warn("journal: prune: removing incident event log", "incident_id", id, "err", err)
	}
	dir := filepath.Join(j.incidentsDir(), id)
	if err := os.RemoveAll(dir); err != nil {
		j.logger.Warn("journal: prune: removing incident directory", "incident_id", id, "err", err)
	}
}

func (j *Journal) totalSize(list []incident.Incident) int64 {
	var total int64
	for _, inc := range list {
		total += j.incidentSize(inc.ID)
	}
	return total
}

func (j *Journal) incidentSize(id string) int64 {
	var total int64
	if fi, err := os.Stat(j.eventPath(id)); err == nil {
		total += fi.Size()
	}
	dir := filepath.Join(j.incidentsDir(), id)
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil //nolint:nilerr // best-effort size accounting; skip unreadable entries
		}
		if fi, ferr := d.Info(); ferr == nil {
			total += fi.Size()
		}
		return nil
	})
	return total
}

func (j *Journal) writeClosed(list []incident.Incident) error {
	var buf bytes.Buffer
	for _, inc := range list {
		data, err := json.Marshal(inc)
		if err != nil {
			return fmt.Errorf("journal: marshaling closed incident %s: %w", inc.ID, err)
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}
	return writeFileAtomic(j.closedPath(), buf.Bytes())
}

// appendLine appends one JSON-encoded line to path (O_APPEND, create if
// missing) and fsyncs before returning.
func appendLine(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("journal: marshaling: %w", err)
	}
	data = append(data, '\n')

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("journal: opening %s: %w", path, err)
	}
	defer func() { _ = f.Close() }() // fsynced below; a Close error here can't lose data already on disk

	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("journal: writing %s: %w", path, err)
	}
	return f.Sync()
}

// writeFileAtomic writes data to a temp file in path's directory, fsyncs it,
// then renames it onto path.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("journal: creating temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }() // no-op once the rename below succeeds

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() // already returning the write error; nothing left to lose
		return fmt.Errorf("journal: writing temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // already returning the sync error; nothing left to lose
		return fmt.Errorf("journal: fsyncing temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("journal: closing temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("journal: renaming into place: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync() // best-effort: durability of the rename itself
		_ = d.Close()
	}
	return nil
}
