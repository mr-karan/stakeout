package probe

import (
	"context"
	"log/slog"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// fakeProber is a minimal Prober for scheduler tests.
type fakeProber struct {
	family   Family
	target   string
	interval time.Duration
	fn       func(ctx context.Context) Result
}

func (f *fakeProber) Family() Family                   { return f.family }
func (f *fakeProber) Target() string                   { return f.target }
func (f *fakeProber) Interval() time.Duration          { return f.interval }
func (f *fakeProber) Probe(ctx context.Context) Result { return f.fn(ctx) }

func newFakeProber(target string, interval time.Duration, fn func(ctx context.Context) Result) *fakeProber {
	return &fakeProber{family: FamilyICMP, target: target, interval: interval, fn: fn}
}

// waitUntil polls cond every 2ms until it returns true or the deadline
// passes, failing the test on timeout. This is synchronization polling, not
// a timing-dependent correctness sleep.
func waitUntil(t *testing.T, deadline time.Duration, cond func() bool) {
	t.Helper()
	end := time.Now().Add(deadline)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("condition not met within %s", deadline)
	}
}

func TestScheduler_NoGoroutineLeaks(t *testing.T) {
	var calls atomic.Int64
	probers := []Prober{
		newFakeProber("a", 5*time.Millisecond, func(ctx context.Context) Result {
			calls.Add(1)
			return Result{Family: FamilyICMP, Target: "a"}
		}),
		newFakeProber("b", 5*time.Millisecond, func(ctx context.Context) Result {
			calls.Add(1)
			return Result{Family: FamilyICMP, Target: "b"}
		}),
	}

	sched := NewScheduler(probers, func(Result) {}, slog.Default())

	before := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		sched.Run(ctx)
		close(done)
	}()

	waitUntil(t, 2*time.Second, func() bool { return calls.Load() >= 4 })

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}

	waitUntil(t, time.Second, func() bool { return runtime.NumGoroutine() <= before })
}

func TestScheduler_SlowProberDoesNotBlockOthers(t *testing.T) {
	var fastCalls, slowCalls atomic.Int64
	block := make(chan struct{})

	probers := []Prober{
		newFakeProber("slow", 5*time.Millisecond, func(ctx context.Context) Result {
			slowCalls.Add(1)
			<-block
			return Result{Family: FamilyICMP, Target: "slow"}
		}),
		newFakeProber("fast", 5*time.Millisecond, func(ctx context.Context) Result {
			fastCalls.Add(1)
			return Result{Family: FamilyICMP, Target: "fast"}
		}),
	}

	sched := NewScheduler(probers, func(Result) {}, slog.Default())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		sched.Run(ctx)
		close(done)
	}()

	waitUntil(t, 2*time.Second, func() bool { return fastCalls.Load() >= 5 })

	if got := slowCalls.Load(); got != 1 {
		t.Errorf("slow prober should have been called exactly once while blocked, got %d", got)
	}

	close(block)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}
}

func TestScheduler_OverrunSkipsTicks(t *testing.T) {
	const interval = 10 * time.Millisecond
	const probeDuration = 35 * time.Millisecond

	var calls atomic.Int64
	var concurrent atomic.Int64
	var maxConcurrent atomic.Int64

	probers := []Prober{
		newFakeProber("overrun", interval, func(ctx context.Context) Result {
			calls.Add(1)
			n := concurrent.Add(1)
			for {
				cur := maxConcurrent.Load()
				if n <= cur || maxConcurrent.CompareAndSwap(cur, n) {
					break
				}
			}
			time.Sleep(probeDuration)
			concurrent.Add(-1)
			return Result{Family: FamilyICMP, Target: "overrun"}
		}),
	}

	sched := NewScheduler(probers, func(Result) {}, slog.Default())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		sched.Run(ctx)
		close(done)
	}()

	// Let ~6 probe-durations elapse; if ticks weren't skipped we'd expect
	// ~21 calls (210ms/10ms). With overrun-skipping we expect far fewer.
	time.Sleep(6 * probeDuration)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not return after ctx cancellation")
	}

	if got := maxConcurrent.Load(); got > 1 {
		t.Errorf("expected at most 1 concurrent probe call for a single prober, got %d", got)
	}
	if got := calls.Load(); got >= 20 {
		t.Errorf("expected overrun to skip ticks (few calls), got %d calls", got)
	}
	if got := calls.Load(); got < 2 {
		t.Errorf("expected at least a couple of calls over the test window, got %d", got)
	}
}

func TestScheduler_JitterIsBelowInterval(t *testing.T) {
	interval := 100 * time.Millisecond
	for _, target := range []string{"a", "b", "c", "some-long-target-name"} {
		j := jitterFor(target, interval)
		if j < 0 || j >= interval {
			t.Errorf("jitterFor(%q, %s) = %s, want in [0, %s)", target, interval, j, interval)
		}
	}
}

func TestScheduler_JitterIsDeterministic(t *testing.T) {
	interval := 100 * time.Millisecond
	a := jitterFor("stable-target", interval)
	b := jitterFor("stable-target", interval)
	if a != b {
		t.Errorf("jitterFor should be deterministic for the same target, got %s and %s", a, b)
	}
}
