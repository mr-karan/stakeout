// Package engine implements stakeout's incident state machine: it turns a
// stream of probe.Result values into a classified incident.State, opens and
// closes durable incidents through the journal, and triggers bounded
// diagnostics. See SPEC.md §6.
package engine

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/netstate"
	"github.com/mr-karan/stakeout/internal/probe"
)

// Journal is the subset of *journal.Journal the engine needs.
//
// SPEC §6.2 pins AppendEvent/SaveActive/ClearActive exactly. Two methods are
// added here beyond that pinned set, both sanctioned extensions matching
// journal.Journal's actual SPEC §7 API:
//   - RecentIncidents(n int) []incident.Incident — Status() needs it to
//     populate StatusSnapshot.Recent.
//   - AppendClosed(inc incident.Incident) error — the engine is the only
//     component that knows an incident has closed; it must tell the journal
//     to write the closed.jsonl summary line RecentIncidents reads back
//     (journal.go documents this the same way from the other side).
type Journal interface {
	AppendEvent(ev incident.Event) error
	SaveActive(inc *incident.Incident) error
	ClearActive() error
	RecentIncidents(n int) []incident.Incident
	AppendClosed(inc incident.Incident) error
}

// DiagRunner is implemented by *diag.Runner. Capture must be async and
// non-blocking: it returns immediately, running the capture in its own
// goroutine, and calls done with the relative file names written (possibly
// empty) when finished.
type DiagRunner interface {
	Capture(incidentID string, seq int, ev incident.Evidence, done func(files []string))
}

// NetState is implemented by *netstate.Collector.
type NetState interface {
	Snapshot() netstate.Snapshot
}

// Metrics is implemented by *metrics.Metrics.
type Metrics interface {
	SetState(s incident.State)
	SetIncidentActive(c incident.Classification, active bool)
	IncIncident(c incident.Classification)
	SetLossRatio(target string, ratio float64)
	SetJitter(target string, seconds float64)
}

// Engine owns the rolling per-target windows, the classifier, and the
// incident state machine. All mutable state is behind mu; HandleResult only
// ever appends to a ring buffer, and every state transition happens inside
// evaluate (called from Run's ticker, or directly by tests).
type Engine struct {
	cfg      config.Incidents
	wan      config.WAN
	resolved *config.Config

	journal Journal
	diag    DiagRunner
	ns      NetState
	metrics Metrics
	logger  *slog.Logger

	// now, when non-nil, replaces time.Now for every timestamp the engine
	// reads. Tests in this package set it directly (unexported field, same
	// package) to drive the state machine without sleeping.
	now func() time.Time

	mu         sync.Mutex
	targets    map[string]*targetWindow
	bootTime   time.Time
	bootSynced bool // bootTime re-stamped from the evaluation clock on first evaluate

	haveLastNetstate bool
	lastNetstate     netstate.Snapshot
	lastNetstateAt   time.Time

	state       incident.State
	since       time.Time
	lastVerdict verdict

	incidentStreak int // consecutive incident-severity verdicts while inactive (open debounce)

	active       *incident.Incident
	diagSeq      int
	recovering   bool
	recoverSince time.Time

	reclassifyPending incident.Classification
	reclassifyStreak  int
}

// New builds an Engine. active is the incident recovered from the journal
// at boot (nil if none) — SPEC §6.4's restart-recovery path.
func New(cfg config.Incidents, wan config.WAN, resolved *config.Config,
	j Journal, d DiagRunner, ns NetState, m Metrics,
	active *incident.Incident,
	logger *slog.Logger,
) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	e := &Engine{
		cfg:      cfg,
		wan:      wan,
		resolved: resolved,
		journal:  j,
		diag:     d,
		ns:       ns,
		metrics:  m,
		logger:   logger,
		targets:  map[string]*targetWindow{},
	}
	e.registerTargets()

	e.bootTime = e.clock()
	e.since = e.bootTime

	if active != nil {
		e.active = active
		e.state = incident.StateIncident
		e.resumeActive(active)
	} else {
		e.state = incident.StateHealthy
	}

	return e
}

// resumeActive implements the SPEC §6.4 restart-recovery path: it never
// mints a new incident ID, appends resumed_after_restart, and marks the
// incident as resumed.
func (e *Engine) resumeActive(active *incident.Incident) {
	now := e.bootTime
	ev := incident.Event{
		Time:           now,
		IncidentID:     active.ID,
		Kind:           incident.EventResumedAfterRestart,
		State:          incident.StateIncident,
		Classification: active.Classification,
		Confidence:     active.Confidence,
	}
	if err := e.journal.AppendEvent(ev); err != nil {
		e.logger.Error("engine: append resumed_after_restart event", "incident_id", active.ID, "err", err)
	}
	if !active.ResumedRestart {
		active.ResumedRestart = true
		if err := e.journal.SaveActive(active); err != nil {
			e.logger.Error("engine: persist resumed active incident", "incident_id", active.ID, "err", err)
		}
	}
}

// windowSlots returns the ring-buffer capacity for a target probed at the
// given interval: window_size/interval, minimum 4 (SPEC §6.2).
func (e *Engine) windowSlots(interval time.Duration) int {
	if interval <= 0 {
		return 4
	}
	n := int(e.cfg.WindowSize / interval)
	if n < 4 {
		n = 4
	}
	return n
}

func (e *Engine) registerTargets() {
	if e.resolved.Probes.Gateway.Enabled {
		e.targets[windowKey(string(probe.FamilyGateway), "gateway")] = newTargetWindow(
			string(probe.FamilyGateway), "gateway", "", e.windowSlots(e.resolved.Probes.Gateway.Interval))
	}
	for _, t := range e.resolved.Probes.ICMP {
		e.targets[windowKey(string(probe.FamilyICMP), t.Name)] = newTargetWindow(
			string(probe.FamilyICMP), t.Name, "", e.windowSlots(t.Interval))
	}
	for _, t := range e.resolved.Probes.TCP {
		e.targets[windowKey(string(probe.FamilyTCP), t.Name)] = newTargetWindow(
			string(probe.FamilyTCP), t.Name, "", e.windowSlots(t.Interval))
	}
	for _, t := range e.resolved.Probes.HTTPS {
		e.targets[windowKey(string(probe.FamilyHTTPS), t.Name)] = newTargetWindow(
			string(probe.FamilyHTTPS), t.Name, "", e.windowSlots(t.Interval))
	}
	for _, r := range e.resolved.Probes.DNS.Resolvers {
		e.targets[windowKey(string(probe.FamilyDNS), r.Name)] = newTargetWindow(
			string(probe.FamilyDNS), r.Name, r.Group, e.windowSlots(e.resolved.Probes.DNS.Interval))
	}
}

func windowKey(family, target string) string { return family + "|" + target }

func (e *Engine) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

// HandleResult is the thread-safe, non-blocking probe sink: it only appends
// to the target's ring buffer under mu. No classification happens here.
func (e *Engine) HandleResult(r probe.Result) {
	e.mu.Lock()
	defer e.mu.Unlock()

	key := windowKey(string(r.Family), r.Target)
	w, ok := e.targets[key]
	if !ok {
		// Shouldn't happen with production wiring (every prober is built
		// from the same resolved config the engine registered targets
		// from) — but rather than silently drop a result for an unknown
		// target, track it with a minimally sized window.
		w = newTargetWindow(string(r.Family), r.Target, "", 4)
		e.targets[key] = w
	}
	w.add(r)
}

// Run evaluates on cfg.EvaluationInterval until ctx is done, then persists
// the active incident (if any) and returns.
func (e *Engine) Run(ctx context.Context) {
	interval := e.cfg.EvaluationInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.mu.Lock()
			if e.active != nil {
				if err := e.journal.SaveActive(e.active); err != nil {
					e.logger.Error("engine: persist active incident on shutdown", "err", err)
				}
			}
			e.mu.Unlock()
			return
		case <-ticker.C:
			e.evaluate(e.clock())
		}
	}
}

// evaluate builds a view, classifies it, and drives the state machine. It
// is the single place classify() is invoked outside of tests.
func (e *Engine) evaluate(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Sync bootTime to the evaluation clock on the first cycle: New()
	// stamps it with the constructor-time clock, but the restart-close
	// guard compares it against evaluation timestamps, and the two must
	// come from the same source. (Tests inject a fake clock after New;
	// in production this also tolerates a wall-clock step between
	// construction and the first cycle.)
	if !e.bootSynced {
		e.bootSynced = true
		e.bootTime = now
	}

	v, capacity := e.buildView(now)
	verd := classify(v, e.cfg, capacity)
	e.lastVerdict = verd

	if e.active != nil {
		e.applyVerdictWhileActive(now, verd)
	} else {
		e.applyVerdictWhileInactive(now, verd)
	}

	e.metrics.SetState(e.state)
	for _, w := range e.targets {
		if w.family != string(probe.FamilyICMP) && w.family != string(probe.FamilyGateway) {
			continue
		}
		e.metrics.SetLossRatio(w.target, w.lossRatio())
		e.metrics.SetJitter(w.target, w.jitter())
	}
}

// buildView assembles the classifier's input from the current ring buffers
// and the latest netstate snapshot, and returns the configured WAN capacity
// alongside it (classify's third argument).
func (e *Engine) buildView(now time.Time) (view, float64) {
	snap := e.ns.Snapshot()

	v := view{
		Now:            now,
		LinkUp:         snap.CarrierUp,
		HasRoute:       snap.HasRoute,
		ThroughputMbps: e.throughputMbps(now, snap),
	}

	if w, ok := e.targets[windowKey(string(probe.FamilyGateway), "gateway")]; ok {
		v.Gateway = w.view()
		v.GatewayEverResponded = w.everSucceeded
		v.GatewayResponsive = w.everSucceeded && now.Sub(w.lastSuccessAt) <= 10*time.Minute
	}

	for _, t := range e.resolved.Probes.ICMP {
		if w, ok := e.targets[windowKey(string(probe.FamilyICMP), t.Name)]; ok {
			v.ICMP = append(v.ICMP, w.view())
		}
	}
	for _, t := range e.resolved.Probes.TCP {
		if w, ok := e.targets[windowKey(string(probe.FamilyTCP), t.Name)]; ok {
			v.TCP = append(v.TCP, w.view())
		}
	}
	for _, t := range e.resolved.Probes.HTTPS {
		if w, ok := e.targets[windowKey(string(probe.FamilyHTTPS), t.Name)]; ok {
			v.HTTPS = append(v.HTTPS, w.view())
		}
	}
	for _, r := range e.resolved.Probes.DNS.Resolvers {
		w, ok := e.targets[windowKey(string(probe.FamilyDNS), r.Name)]
		if !ok {
			continue
		}
		if r.Group == "local" {
			v.DNSLocal = append(v.DNSLocal, w.view())
		} else {
			v.DNSPublic = append(v.DNSPublic, w.view())
		}
	}

	return v, e.wan.CapacityMbps
}

// throughputMbps derives a Mbps rate from the netstate byte-counter delta
// between this evaluation and the last one. A counter decrease (interface
// change/reset) is treated as "no data" rather than a negative rate.
func (e *Engine) throughputMbps(now time.Time, snap netstate.Snapshot) float64 {
	defer func() {
		e.lastNetstate = snap
		e.lastNetstateAt = now
		e.haveLastNetstate = true
	}()

	if !e.haveLastNetstate {
		return 0
	}
	elapsed := now.Sub(e.lastNetstateAt).Seconds()
	if elapsed <= 0 {
		return 0
	}
	prevTotal := e.lastNetstate.RxBytes + e.lastNetstate.TxBytes
	curTotal := snap.RxBytes + snap.TxBytes
	if curTotal < prevTotal {
		return 0
	}
	deltaBytes := curTotal - prevTotal
	return float64(deltaBytes) * 8 / 1e6 / elapsed
}

// Status builds the read-only status snapshot served by GET /api/v1/status.
func (e *Engine) Status() incident.StatusSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()

	var activeCopy *incident.Incident
	if e.active != nil {
		c := *e.active
		activeCopy = &c
	}

	classification := e.lastVerdict.Classification
	confidence := e.lastVerdict.Confidence
	if e.active != nil {
		classification = e.active.Classification
		confidence = e.active.Confidence
	}
	if e.state == incident.StateHealthy {
		classification = ""
		confidence = ""
	}

	families := make([]incident.ProbeSummary, 0, len(e.targets))
	for _, w := range e.targets {
		families = append(families, incident.ProbeSummary{
			Family:       w.family,
			Target:       w.target,
			FailStreak:   w.failStreak,
			LossRatio:    w.lossRatio(),
			LastErrClass: w.lastErrClass,
			LastRTTMs:    w.lastRTTSecs * 1000,
		})
	}
	sort.Slice(families, func(i, k int) bool {
		if families[i].Family != families[k].Family {
			return families[i].Family < families[k].Family
		}
		return families[i].Target < families[k].Target
	})

	return incident.StatusSnapshot{
		State:          e.state,
		Since:          e.since,
		Classification: classification,
		Confidence:     confidence,
		Active:         activeCopy,
		Families:       families,
		Recent:         e.journal.RecentIncidents(20),
	}
}
