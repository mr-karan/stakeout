package probe

import (
	"context"
	"hash/fnv"
	"log/slog"
	"sync"
	"time"
)

// Scheduler runs one goroutine per prober with a jittered start (deterministic,
// target-hash based, always < interval) so cycles don't stampede. Each tick
// gets its own context.WithTimeout(parent, prober.Interval()) — the Interval
// is the only per-prober duration exposed by the Prober interface, and acts
// as a backstop deadline; individual probers are responsible for honoring
// their own (typically tighter) configured timeout internally. If a probe
// overruns into the next tick, that tick is skipped, courtesy of standard
// time.Ticker semantics (at most one pending tick is buffered) combined with
// running each prober's ticks sequentially in its own goroutine.
type Scheduler struct {
	probers []Prober
	sink    func(Result)
	logger  *slog.Logger
}

// NewScheduler builds a Scheduler over probers. sink is called from probe
// goroutines on every completed probe and must be fast/non-blocking.
func NewScheduler(probers []Prober, sink func(Result), logger *slog.Logger) *Scheduler {
	if logger == nil {
		logger = slog.Default()
	}
	return &Scheduler{probers: probers, sink: sink, logger: logger}
}

// Run blocks until ctx is cancelled and every prober goroutine has exited.
func (s *Scheduler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, p := range s.probers {
		wg.Add(1)
		go func(p Prober) {
			defer wg.Done()
			s.runProber(ctx, p)
		}(p)
	}
	wg.Wait()
}

func (s *Scheduler) runProber(ctx context.Context, p Prober) {
	interval := p.Interval()

	jitter := jitterFor(p.Target(), interval)
	timer := time.NewTimer(jitter)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	s.tick(ctx, p)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick(ctx, p)
		}
	}
}

func (s *Scheduler) tick(ctx context.Context, p Prober) {
	tctx, cancel := context.WithTimeout(ctx, p.Interval())
	defer cancel()

	result := p.Probe(tctx)
	s.sink(result)
}

// jitterFor deterministically maps a target name to a delay in [0, interval)
// so repeated runs (and multiple probers) don't stampede in lockstep.
func jitterFor(target string, interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(target))
	// interval > 0 is checked above, so this uint64->int64 round trip through
	// % never exceeds interval and can't overflow back into negative.
	return time.Duration(h.Sum64() % uint64(interval)) //nolint:gosec // G115: bounded by interval, see above
}
