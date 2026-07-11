package engine

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/netstate"
	"github.com/mr-karan/stakeout/internal/probe"
)

// ---- fakes -----------------------------------------------------------

// fakeClock is the injectable clock engine_test.go drives the state machine
// with — no sleeps for correctness, per SPEC §13.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeJournal is an in-memory stand-in for *journal.Journal.
type fakeJournal struct {
	mu     sync.Mutex
	active *incident.Incident
	events map[string][]incident.Event
	closed []incident.Incident
}

func newFakeJournal() *fakeJournal {
	return &fakeJournal{events: map[string][]incident.Event{}}
}

func (j *fakeJournal) AppendEvent(ev incident.Event) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.events[ev.IncidentID] = append(j.events[ev.IncidentID], ev)
	return nil
}

func (j *fakeJournal) SaveActive(inc *incident.Incident) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	c := *inc
	j.active = &c
	return nil
}

func (j *fakeJournal) ClearActive() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.active = nil
	return nil
}

func (j *fakeJournal) RecentIncidents(n int) []incident.Incident {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []incident.Incident
	if j.active != nil {
		out = append(out, *j.active)
	}
	for i := len(j.closed) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, j.closed[i])
	}
	return out
}

func (j *fakeJournal) AppendClosed(inc incident.Incident) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.closed = append(j.closed, inc)
	return nil
}

func (j *fakeJournal) eventsFor(id string) []incident.Event {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]incident.Event, len(j.events[id]))
	copy(out, j.events[id])
	return out
}

func (j *fakeJournal) eventIDs() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	ids := make([]string, 0, len(j.events))
	for id := range j.events {
		ids = append(ids, id)
	}
	return ids
}

// fakeDiagRunner mimics the async DiagRunner contract: Capture returns
// immediately and calls done from a separate goroutine, so tests that care
// about diagnostics side effects must call wait() first.
type fakeDiagRunner struct {
	mu    sync.Mutex
	calls []struct {
		incidentID string
		seq        int
	}
	wg sync.WaitGroup
}

func (f *fakeDiagRunner) Capture(incidentID string, seq int, _ incident.Evidence, done func([]string)) {
	f.mu.Lock()
	f.calls = append(f.calls, struct {
		incidentID string
		seq        int
	}{incidentID, seq})
	f.mu.Unlock()

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		done(nil)
	}()
}

func (f *fakeDiagRunner) wait() { f.wg.Wait() }

// fakeNetState is a thread-safe stand-in for *netstate.Collector.
type fakeNetState struct {
	mu   sync.Mutex
	snap netstate.Snapshot
}

func (n *fakeNetState) Snapshot() netstate.Snapshot {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.snap
}

func (n *fakeNetState) set(s netstate.Snapshot) {
	n.mu.Lock()
	n.snap = s
	n.mu.Unlock()
}

// fakeMetrics is a no-op stand-in for *metrics.Metrics.
type fakeMetrics struct{}

func (fakeMetrics) SetState(incident.State)                         {}
func (fakeMetrics) SetIncidentActive(incident.Classification, bool) {}
func (fakeMetrics) IncIncident(incident.Classification)             {}
func (fakeMetrics) SetLossRatio(string, float64)                    {}
func (fakeMetrics) SetJitter(string, float64)                       {}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// testIncidentsCfg is shared with classify_test.go.

func testResolvedConfig() *config.Config {
	return &config.Config{
		Probes: config.Probes{
			Gateway: config.GatewayProbe{Enabled: true, Interval: 5 * time.Second, Timeout: 2 * time.Second},
			ICMP: []config.ICMPTarget{
				{Name: "icmp-a", Address: "1.1.1.1", Interval: 5 * time.Second, Timeout: 2 * time.Second},
				{Name: "icmp-b", Address: "8.8.8.8", Interval: 5 * time.Second, Timeout: 2 * time.Second},
			},
			TCP: []config.TCPTarget{
				{Name: "tcp-a", Address: "1.1.1.1:443", Interval: 15 * time.Second, Timeout: 5 * time.Second},
				{Name: "tcp-b", Address: "9.9.9.9:443", Interval: 15 * time.Second, Timeout: 5 * time.Second},
			},
			HTTPS: []config.HTTPSTarget{
				{Name: "https-a", URL: "https://a.example/generate_204", ExpectStatus: 204, Interval: 15 * time.Second, Timeout: 5 * time.Second},
				{Name: "https-b", URL: "https://b.example/generate_204", ExpectStatus: 204, Interval: 15 * time.Second, Timeout: 5 * time.Second},
			},
			DNS: config.DNSProbe{
				QueryName:  "example.com.",
				QueryTypes: []string{"A"},
				Interval:   10 * time.Second,
				Timeout:    3 * time.Second,
				Resolvers: []config.DNSResolver{
					{Name: "adguard", Address: "100.64.0.1:53", Group: "local"},
					{Name: "cloudflare", Address: "1.1.1.1:53", Group: "public"},
					{Name: "google", Address: "8.8.8.8:53", Group: "public"},
				},
			},
		},
	}
}

func newTestEngine(t *testing.T) (*Engine, *fakeJournal, *fakeDiagRunner, *fakeNetState, *fakeClock) {
	t.Helper()
	clock := &fakeClock{t: time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)}
	j := newFakeJournal()
	diag := &fakeDiagRunner{}
	ns := &fakeNetState{}
	ns.set(netstate.Snapshot{CarrierUp: true, HasRoute: true})
	m := fakeMetrics{}

	eng := New(testIncidentsCfg(), config.WAN{}, testResolvedConfig(), j, diag, ns, m, nil, discardLogger())
	eng.now = clock.now
	return eng, j, diag, ns, clock
}

func feedFails(eng *Engine, clock *fakeClock, family probe.Family, target string, n int) {
	for i := 0; i < n; i++ {
		eng.HandleResult(probe.Result{Family: family, Target: target, Time: clock.now(), Success: false, ErrClass: probe.ErrTimeout})
	}
}

func feedSuccesses(eng *Engine, clock *fakeClock, family probe.Family, target string, n int, withRTT bool) {
	for i := 0; i < n; i++ {
		var fields map[string]float64
		if withRTT {
			fields = map[string]float64{"rtt_seconds": 0.01}
		}
		eng.HandleResult(probe.Result{Family: family, Target: target, Time: clock.now(), Success: true, Fields: fields})
	}
}

// openWANOutage drives fail streaks + open-debounce evaluations until a
// wan_outage incident is open, and returns its ID.
func openWANOutage(t *testing.T, eng *Engine, clock *fakeClock) string {
	t.Helper()
	feedFails(eng, clock, probe.FamilyICMP, "icmp-a", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyICMP, "icmp-b", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyHTTPS, "https-a", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyHTTPS, "https-b", eng.cfg.OpenAfterEvals)

	for i := 0; i < eng.cfg.OpenAfterEvals; i++ {
		clock.advance(eng.cfg.EvaluationInterval)
		eng.evaluate(clock.now())
	}
	id := activeID(eng)
	if id == "" {
		t.Fatalf("openWANOutage: no incident opened")
	}
	return id
}

// recoverAllTargets overwrites icmp-a/b and https-a/b's windows with
// successes, big enough to flush out any window capacity used in tests.
func recoverAllTargets(eng *Engine, clock *fakeClock) {
	const n = 20
	feedSuccesses(eng, clock, probe.FamilyICMP, "icmp-a", n, true)
	feedSuccesses(eng, clock, probe.FamilyICMP, "icmp-b", n, true)
	feedSuccesses(eng, clock, probe.FamilyHTTPS, "https-a", n, false)
	feedSuccesses(eng, clock, probe.FamilyHTTPS, "https-b", n, false)
}

func activeID(eng *Engine) string {
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if eng.active == nil {
		return ""
	}
	return eng.active.ID
}

func activeClassification(eng *Engine) incident.Classification {
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if eng.active == nil {
		return ""
	}
	return eng.active.Classification
}

func recoveringFlag(eng *Engine) bool {
	eng.mu.Lock()
	defer eng.mu.Unlock()
	return eng.recovering
}

func hasEventKind(events []incident.Event, kind incident.EventKind) bool {
	for _, ev := range events {
		if ev.Kind == kind {
			return true
		}
	}
	return false
}

// ---- tests -------------------------------------------------------------

func TestEngine_OpenDebounce_ExactlyOneIncidentAfterNEvals(t *testing.T) {
	eng, j, diag, _, clock := newTestEngine(t)

	feedFails(eng, clock, probe.FamilyICMP, "icmp-a", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyICMP, "icmp-b", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyHTTPS, "https-a", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyHTTPS, "https-b", eng.cfg.OpenAfterEvals)

	for i := 0; i < eng.cfg.OpenAfterEvals-1; i++ {
		clock.advance(eng.cfg.EvaluationInterval)
		eng.evaluate(clock.now())
		if got := activeID(eng); got != "" {
			t.Fatalf("opened before debounce completed (eval %d): id=%s", i+1, got)
		}
	}
	clock.advance(eng.cfg.EvaluationInterval)
	eng.evaluate(clock.now())
	id := activeID(eng)
	if id == "" {
		t.Fatalf("expected an incident to be open after %d consecutive incident verdicts", eng.cfg.OpenAfterEvals)
	}

	// Further incident-severity evaluations must not open a second incident
	// (no duplicate opens).
	for i := 0; i < 5; i++ {
		clock.advance(eng.cfg.EvaluationInterval)
		eng.evaluate(clock.now())
	}
	if got := activeID(eng); got != id {
		t.Fatalf("incident ID changed across repeated incident verdicts: got %s want %s", got, id)
	}

	diag.wait()
	if len(j.events) != 1 {
		t.Fatalf("expected exactly one incident's worth of events, got %d incidents: %v", len(j.events), j.eventIDs())
	}
	if len(j.closed) != 0 {
		t.Fatalf("incident should still be open, got %d closed", len(j.closed))
	}
	if !hasEventKind(j.eventsFor(id), incident.EventOpened) {
		t.Fatalf("expected an opened event")
	}
}

func TestEngine_CloseDebounce(t *testing.T) {
	eng, j, diag, _, clock := newTestEngine(t)
	id := openWANOutage(t, eng, clock)

	recoverAllTargets(eng, clock)

	clock.advance(eng.cfg.EvaluationInterval)
	eng.evaluate(clock.now()) // severity < incident -> recovering starts
	if got := activeID(eng); got != id {
		t.Fatalf("incident closed/changed too early: got %s want %s", got, id)
	}

	// Not yet close_after -> must not close.
	clock.advance(eng.cfg.CloseAfter - eng.cfg.EvaluationInterval)
	eng.evaluate(clock.now())
	if got := activeID(eng); got != id {
		t.Fatalf("incident closed before close_after elapsed: got %s want %s", got, id)
	}

	// Past close_after -> must close.
	clock.advance(2 * eng.cfg.EvaluationInterval)
	eng.evaluate(clock.now())
	if got := activeID(eng); got != "" {
		t.Fatalf("expected incident closed, still active: %s", got)
	}

	diag.wait()
	events := j.eventsFor(id)
	if !hasEventKind(events, incident.EventRecovering) {
		t.Fatalf("expected a recovering event: %+v", events)
	}
	if !hasEventKind(events, incident.EventClosed) {
		t.Fatalf("expected a closed event: %+v", events)
	}
	if len(j.closed) != 1 {
		t.Fatalf("expected exactly one closed-incident summary, got %d", len(j.closed))
	}
	if j.active != nil {
		t.Fatalf("expected active.json cleared, got %+v", j.active)
	}
}

func TestEngine_RecoveryAborted_KeepsID(t *testing.T) {
	eng, j, _, _, clock := newTestEngine(t)
	id := openWANOutage(t, eng, clock)

	recoverAllTargets(eng, clock)
	clock.advance(eng.cfg.EvaluationInterval)
	eng.evaluate(clock.now())
	if !recoveringFlag(eng) {
		t.Fatalf("expected recovering=true after a sub-incident verdict")
	}

	// Re-fail before close_after elapses.
	feedFails(eng, clock, probe.FamilyICMP, "icmp-a", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyICMP, "icmp-b", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyHTTPS, "https-a", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyHTTPS, "https-b", eng.cfg.OpenAfterEvals)
	clock.advance(eng.cfg.EvaluationInterval)
	eng.evaluate(clock.now())

	if got := activeID(eng); got != id {
		t.Fatalf("incident ID changed on recovery_aborted: got %s want %s", got, id)
	}
	if recoveringFlag(eng) {
		t.Fatalf("recovering should be cleared after an abort")
	}
	events := j.eventsFor(id)
	if !hasEventKind(events, incident.EventRecovering) || !hasEventKind(events, incident.EventRecoveryAborted) {
		t.Fatalf("expected recovering+recovery_aborted events, got %+v", events)
	}
	if len(j.closed) != 0 {
		t.Fatalf("incident must still be open, got %d closed", len(j.closed))
	}
}

func TestEngine_Reclassify_KeepsID(t *testing.T) {
	eng, j, diag, _, clock := newTestEngine(t)
	id := openWANOutage(t, eng, clock)

	// Recover icmp/https (making controls healthy) while hard-failing the
	// public DNS resolvers instead -> classification changes from
	// wan_outage to dns_outage without ever dropping below incident
	// severity (so this is a reclassification, not a recovery).
	recoverAllTargets(eng, clock)
	feedFails(eng, clock, probe.FamilyDNS, "cloudflare", eng.cfg.OpenAfterEvals)
	feedFails(eng, clock, probe.FamilyDNS, "google", eng.cfg.OpenAfterEvals)

	for i := 0; i < eng.cfg.OpenAfterEvals; i++ {
		clock.advance(eng.cfg.EvaluationInterval)
		eng.evaluate(clock.now())
	}
	diag.wait()

	if got := activeID(eng); got != id {
		t.Fatalf("incident ID changed on reclassify: got %s want %s", got, id)
	}
	if cls := activeClassification(eng); cls != incident.ClassificationDNSOutage {
		t.Fatalf("classification = %v, want dns_outage", cls)
	}
	events := j.eventsFor(id)
	if !hasEventKind(events, incident.EventReclassified) {
		t.Fatalf("expected a reclassified event, got %+v", events)
	}
	if recoveringFlag(eng) {
		t.Fatalf("reclassification must not go through the recovering path")
	}
}

func TestEngine_RestartResume_KeepsIDAndNoPrematureClose(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)}
	j := newFakeJournal()
	diag := &fakeDiagRunner{}
	ns := &fakeNetState{}
	ns.set(netstate.Snapshot{CarrierUp: true, HasRoute: true})
	m := fakeMetrics{}
	cfg := testIncidentsCfg()

	prior := &incident.Incident{
		ID:             "inc-20260710-115000-abcd",
		OpenedAt:       clock.t.Add(-5 * time.Minute),
		Classification: incident.ClassificationWANOutage,
		Confidence:     incident.ConfidenceHigh,
	}

	eng := New(cfg, config.WAN{}, testResolvedConfig(), j, diag, ns, m, prior, discardLogger())
	eng.now = clock.now

	if got := activeID(eng); got != prior.ID {
		t.Fatalf("resumed incident ID mismatch: got %s want %s", got, prior.ID)
	}
	if !hasEventKind(j.eventsFor(prior.ID), incident.EventResumedAfterRestart) {
		t.Fatalf("expected a resumed_after_restart event")
	}
	if !prior.ResumedRestart {
		t.Fatalf("expected ResumedRestart flag set on the resumed incident")
	}

	// Ring buffers are empty after "restart" -> classify() sees a clean
	// view -> a sub-incident verdict every evaluation -> recovering starts
	// immediately. It must NOT be allowed to close before close_after of
	// fresh uptime has elapsed, even though every window looks healthy.
	clock.advance(1 * time.Second)
	eng.evaluate(clock.now())
	if got := activeID(eng); got != prior.ID {
		t.Fatalf("incident closed/changed prematurely (t+1s): got %s", got)
	}

	clock.advance(cfg.CloseAfter - 2*time.Second)
	eng.evaluate(clock.now())
	if got := activeID(eng); got != prior.ID {
		t.Fatalf("incident closed before close_after of fresh uptime elapsed: got %s", got)
	}

	clock.advance(5 * time.Second)
	eng.evaluate(clock.now())
	if got := activeID(eng); got != "" {
		t.Fatalf("expected incident to close once fresh uptime exceeded close_after, still active: %s", got)
	}
	if len(j.closed) != 1 {
		t.Fatalf("expected exactly one closed incident, got %d", len(j.closed))
	}
	if j.closed[0].ID != prior.ID {
		t.Fatalf("closed incident ID = %s, want %s (must never mint a new ID while resuming)", j.closed[0].ID, prior.ID)
	}
}

func TestEngine_Run_PersistsActiveOnShutdown(t *testing.T) {
	eng, j, _, _, clock := newTestEngine(t)

	eng.mu.Lock()
	eng.active = &incident.Incident{ID: "inc-shutdown-test", OpenedAt: clock.now()}
	eng.state = incident.StateIncident
	eng.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		eng.Run(ctx)
		close(done)
	}()
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}

	if j.active == nil || j.active.ID != "inc-shutdown-test" {
		t.Fatalf("expected the active incident to be persisted on shutdown, got %+v", j.active)
	}
}
