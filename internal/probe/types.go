// Package probe defines the probe core: the shared Result/Prober contract
// and the scheduler that runs probers on jittered ticks. Individual probe
// families (icmp, tcp, dns, https, gateway) implement Prober elsewhere.
package probe

import (
	"context"
	"net/netip"
	"time"
)

// Family identifies which probe produced a Result.
type Family string

const (
	FamilyGateway Family = "gateway"
	FamilyICMP    Family = "icmp"
	FamilyTCP     Family = "tcp"
	FamilyDNS     Family = "dns"
	FamilyHTTPS   Family = "https"
)

// ErrClass values are a FIXED enum; probers must never emit free-form error
// text here (that belongs in logs, not in a label-bound field).
const (
	ErrNone        = ""
	ErrTimeout     = "timeout"
	ErrRefused     = "refused"
	ErrUnreachable = "unreachable"
	ErrDNS         = "dns_error"
	ErrTLS         = "tls_error"
	ErrBadStatus   = "bad_status"
	ErrNoRoute     = "no_route"
	ErrRcode       = "bad_rcode"
	ErrOther       = "other"
)

// Result is one probe outcome. Fields/Meta keys are fixed per family (see
// SPEC.md §4.x); Target is always a validated config name (or "gateway").
type Result struct {
	Family   Family
	Target   string
	Time     time.Time
	Duration time.Duration
	Success  bool
	ErrClass string
	Fields   map[string]float64
	Meta     map[string]string
}

// Prober is implemented by every probe family.
type Prober interface {
	Family() Family
	Target() string
	Interval() time.Duration
	// Probe must respect ctx and return within ctx deadline + small grace.
	Probe(ctx context.Context) Result
}

// RouteSource is implemented by *netstate.Collector; the gateway prober uses
// it to discover the current default route each cycle.
type RouteSource interface {
	DefaultRoute() (gw netip.Addr, iface string, ok bool)
}
