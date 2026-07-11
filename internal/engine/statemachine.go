package engine

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/mr-karan/stakeout/internal/incident"
)

// newIncidentID mints "inc-<UTC yyyymmdd-hhmmss>-<4 hex crypto/rand>" (SPEC §6.4).
func newIncidentID(now time.Time) string {
	var b [2]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never errors on a fixed-size buffer
	return fmt.Sprintf("inc-%s-%02x%02x", now.UTC().Format("20060102-150405"), b[0], b[1])
}

// applyVerdictWhileInactive runs the SPEC §6.4 open debounce: no active
// incident exists, so healthy/degraded/incident verdicts move the visible
// state freely (no journal writes) until an incident-severity verdict
// fires open_after_evals times in a row, at which point an incident opens.
func (e *Engine) applyVerdictWhileInactive(now time.Time, verd verdict) {
	if verd.Severity != incident.StateIncident {
		e.incidentStreak = 0
		e.setVisibleState(verd.Severity, now)
		return
	}

	e.incidentStreak++
	if e.incidentStreak >= e.cfg.OpenAfterEvals {
		e.openIncident(now, verd)
		e.incidentStreak = 0
		return
	}
	// Debouncing: don't claim "incident" until it's minted an ID, but
	// don't pretend everything's fine either.
	e.setVisibleState(incident.StateDegraded, now)
}

// applyVerdictWhileActive runs the SPEC §6.4 reclassification/recovery/close
// debounces for an already-open incident.
func (e *Engine) applyVerdictWhileActive(now time.Time, verd verdict) {
	if verd.Severity == incident.StateIncident {
		if e.recovering {
			e.recovering = false
			e.appendSimpleEvent(now, incident.EventRecoveryAborted)
		}
		e.trackReclassification(now, verd)
		return
	}

	if !e.recovering {
		e.recovering = true
		e.recoverSince = now
		e.appendSimpleEvent(now, incident.EventRecovering)
	}

	// SPEC §6.4 restart-recovery guard: ring buffers start empty after a
	// restart, so the close debounce must never complete before
	// close_after of *fresh uptime* has elapsed, even if every window
	// looks perfectly healthy (because it's empty). Checking this
	// unconditionally is safe for non-resumed incidents too: by the time
	// open_after_evals to open plus close_after to recover have both
	// elapsed, more than close_after has always passed since boot.
	if now.Sub(e.bootTime) < e.cfg.CloseAfter {
		return
	}

	if now.Sub(e.recoverSince) >= e.cfg.CloseAfter {
		e.closeIncident(now, verd)
	}
}

func (e *Engine) setVisibleState(s incident.State, now time.Time) {
	if e.state != s {
		e.state = s
		e.since = now
	}
}

func (e *Engine) openIncident(now time.Time, verd verdict) {
	inc := &incident.Incident{
		ID:             newIncidentID(now),
		OpenedAt:       now,
		Classification: verd.Classification,
		Confidence:     verd.Confidence,
		Evidence:       verd.Evidence,
	}
	e.active = inc
	e.state = incident.StateIncident
	e.since = now
	e.recovering = false
	e.reclassifyStreak = 0
	e.reclassifyPending = ""
	e.diagSeq = 0

	if err := e.journal.SaveActive(inc); err != nil {
		e.logger.Error("engine: persist newly opened incident", "incident_id", inc.ID, "err", err)
	}
	ev := incident.Event{
		Time:           now,
		IncidentID:     inc.ID,
		Kind:           incident.EventOpened,
		State:          incident.StateIncident,
		Classification: verd.Classification,
		Confidence:     verd.Confidence,
		Evidence:       &verd.Evidence,
	}
	if err := e.journal.AppendEvent(ev); err != nil {
		e.logger.Error("engine: append opened event", "incident_id", inc.ID, "err", err)
	}

	e.metrics.IncIncident(verd.Classification)
	e.metrics.SetIncidentActive(verd.Classification, true)

	e.triggerDiagnostics(inc.ID, verd.Evidence)
}

// trackReclassification implements the SPEC §6.4 reclassification debounce:
// a classification change must persist for open_after_evals consecutive
// evaluations before it's recorded as a "reclassified" event (same incident
// ID — a material change, not a new incident).
func (e *Engine) trackReclassification(now time.Time, verd verdict) {
	if verd.Classification == e.active.Classification {
		e.reclassifyStreak = 0
		e.reclassifyPending = ""
		return
	}
	if e.reclassifyPending != verd.Classification {
		e.reclassifyPending = verd.Classification
		e.reclassifyStreak = 1
		return
	}
	e.reclassifyStreak++
	if e.reclassifyStreak >= e.cfg.OpenAfterEvals {
		e.reclassify(now, verd)
		e.reclassifyStreak = 0
		e.reclassifyPending = ""
	}
}

func (e *Engine) reclassify(now time.Time, verd verdict) {
	prevClassification := e.active.Classification
	e.active.Classification = verd.Classification
	e.active.Confidence = verd.Confidence
	e.active.Evidence = verd.Evidence

	if err := e.journal.SaveActive(e.active); err != nil {
		e.logger.Error("engine: persist reclassified incident", "incident_id", e.active.ID, "err", err)
	}
	ev := incident.Event{
		Time:           now,
		IncidentID:     e.active.ID,
		Kind:           incident.EventReclassified,
		State:          incident.StateIncident,
		Classification: verd.Classification,
		Confidence:     verd.Confidence,
		Evidence:       &verd.Evidence,
	}
	if err := e.journal.AppendEvent(ev); err != nil {
		e.logger.Error("engine: append reclassified event", "incident_id", e.active.ID, "err", err)
	}

	if prevClassification != verd.Classification {
		e.metrics.SetIncidentActive(prevClassification, false)
		e.metrics.SetIncidentActive(verd.Classification, true)
	}

	e.triggerDiagnostics(e.active.ID, verd.Evidence)
}

func (e *Engine) closeIncident(now time.Time, verd verdict) {
	closedAt := now
	e.active.ClosedAt = &closedAt
	closedSummary := *e.active
	classification := e.active.Classification

	ev := incident.Event{
		Time:           now,
		IncidentID:     e.active.ID,
		Kind:           incident.EventClosed,
		State:          verd.Severity,
		Classification: classification,
		Confidence:     e.active.Confidence,
	}
	if err := e.journal.AppendEvent(ev); err != nil {
		e.logger.Error("engine: append closed event", "incident_id", closedSummary.ID, "err", err)
	}
	if err := e.journal.AppendClosed(closedSummary); err != nil {
		e.logger.Error("engine: append closed summary", "incident_id", closedSummary.ID, "err", err)
	}
	if err := e.journal.ClearActive(); err != nil {
		e.logger.Error("engine: clear active incident", "incident_id", closedSummary.ID, "err", err)
	}

	e.metrics.SetIncidentActive(classification, false)

	e.active = nil
	e.recovering = false
	e.incidentStreak = 0
	e.state = verd.Severity
	e.since = now
}

// appendSimpleEvent appends a recovering/recovery_aborted event for the
// active incident, carrying no evidence delta.
func (e *Engine) appendSimpleEvent(now time.Time, kind incident.EventKind) {
	ev := incident.Event{
		Time:           now,
		IncidentID:     e.active.ID,
		Kind:           kind,
		State:          e.state,
		Classification: e.active.Classification,
		Confidence:     e.active.Confidence,
	}
	if err := e.journal.AppendEvent(ev); err != nil {
		e.logger.Error("engine: append event", "kind", kind, "incident_id", e.active.ID, "err", err)
	}
}

// triggerDiagnostics fires a fire-and-forget diagnostics capture for the
// active incident. The DiagRunner contract guarantees Capture returns
// immediately; done is invoked later from the runner's own goroutine, so it
// must re-acquire mu and re-check that this incident is still the active
// one (it may have closed, or reclassified again, in the meantime).
func (e *Engine) triggerDiagnostics(incidentID string, ev incident.Evidence) {
	e.diagSeq++
	seq := e.diagSeq

	e.diag.Capture(incidentID, seq, ev, func(files []string) {
		e.mu.Lock()
		defer e.mu.Unlock()

		if e.active == nil || e.active.ID != incidentID {
			return // incident closed since the capture started
		}
		e.active.DiagCaptures++
		if err := e.journal.SaveActive(e.active); err != nil {
			e.logger.Error("engine: persist diag capture count", "incident_id", incidentID, "err", err)
		}
		doneEv := incident.Event{
			Time:           e.clock(),
			IncidentID:     incidentID,
			Kind:           incident.EventDiagnosticsCaptured,
			State:          e.state,
			Classification: e.active.Classification,
			Confidence:     e.active.Confidence,
			DiagFiles:      files,
		}
		if err := e.journal.AppendEvent(doneEv); err != nil {
			e.logger.Error("engine: append diagnostics_captured event", "incident_id", incidentID, "err", err)
		}
	})
}
