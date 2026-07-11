package engine

import (
	"time"

	"github.com/mr-karan/stakeout/internal/probe"
)

// slot is one probe result recorded into a targetWindow's ring buffer.
type slot struct {
	time       time.Time
	success    bool
	errClass   string
	hasRTT     bool
	rttSeconds float64
}

// targetWindow is a fixed-capacity ring buffer of the most recent results
// for one (family, target) pair, plus small pieces of state that must
// survive slot eviction:
//
//   - failStreak: the state machine's hard-failing threshold (SPEC §6.3)
//     needs the *current* consecutive-failure count, not a windowed one.
//   - everSucceeded / lastSuccessAt: the gateway responsiveness gate looks
//     back 10 minutes (SPEC §6.3), a horizon that can exceed the window
//     (e.g. window_size=60s at a 5s interval is only 12 slots / 60s).
type targetWindow struct {
	family string
	target string
	group  string // DNS resolver group ("local"/"public"); "" for every other family

	buf    []slot
	pos    int
	filled int

	failStreak    int
	lastErrClass  string
	lastRTTSecs   float64
	hasRTTFamily  bool // whether this family has ever reported rtt_seconds
	everSucceeded bool
	lastSuccessAt time.Time
}

// newTargetWindow creates a ring buffer of the given capacity (min 4, per
// SPEC §6.2).
func newTargetWindow(family, target, group string, capacity int) *targetWindow {
	if capacity < 4 {
		capacity = 4
	}
	return &targetWindow{family: family, target: target, group: group, buf: make([]slot, capacity)}
}

// add records one probe result.
func (w *targetWindow) add(r probe.Result) {
	s := slot{time: r.Time, success: r.Success, errClass: r.ErrClass}
	if rtt, ok := r.Fields["rtt_seconds"]; ok {
		s.hasRTT = true
		s.rttSeconds = rtt
		w.hasRTTFamily = true
		w.lastRTTSecs = rtt
	}

	w.buf[w.pos] = s
	w.pos = (w.pos + 1) % len(w.buf)
	if w.filled < len(w.buf) {
		w.filled++
	}

	if r.Success {
		w.failStreak = 0
		w.everSucceeded = true
		w.lastSuccessAt = r.Time
	} else {
		w.failStreak++
	}
	w.lastErrClass = r.ErrClass
}

// ordered returns the filled slots oldest-first.
func (w *targetWindow) ordered() []slot {
	if w.filled == 0 {
		return nil
	}
	out := make([]slot, 0, w.filled)
	start := (w.pos - w.filled + len(w.buf)) % len(w.buf)
	for i := 0; i < w.filled; i++ {
		out = append(out, w.buf[(start+i)%len(w.buf)])
	}
	return out
}

// lossRatio is the fraction of failed results in the window (0 when empty).
func (w *targetWindow) lossRatio() float64 {
	if w.filled == 0 {
		return 0
	}
	fails := 0
	for _, s := range w.ordered() {
		if !s.success {
			fails++
		}
	}
	return float64(fails) / float64(w.filled)
}

// jitter is the mean absolute successive RTT difference over the window.
// Meaningful for ICMP-family (icmp/gateway) targets only; callers only ask
// for it there.
func (w *targetWindow) jitter() float64 {
	var rtts []float64
	for _, s := range w.ordered() {
		if s.hasRTT {
			rtts = append(rtts, s.rttSeconds)
		}
	}
	if len(rtts) < 2 {
		return 0
	}
	var sum float64
	for i := 1; i < len(rtts); i++ {
		diff := rtts[i] - rtts[i-1]
		if diff < 0 {
			diff = -diff
		}
		sum += diff
	}
	return sum / float64(len(rtts)-1)
}

// view snapshots this window into the classifier's input shape.
func (w *targetWindow) view() targetView {
	return targetView{
		Family:       w.family,
		Target:       w.target,
		Group:        w.group,
		FailStreak:   w.failStreak,
		LossRatio:    w.lossRatio(),
		HasRTT:       w.hasRTTFamily,
		RTTMs:        w.lastRTTSecs * 1000,
		LastErrClass: w.lastErrClass,
	}
}
