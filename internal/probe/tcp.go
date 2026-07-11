// TCP prober (SPEC.md §4.3): a bare connect probe with no data exchange.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// TCP probes a host:port target with a plain TCP connect. See SPEC.md §4.3.
type TCP struct {
	name     string
	address  string
	interval time.Duration
	timeout  time.Duration
}

// NewTCP builds a TCP prober for address, which must already be a valid
// host:port (config validation enforces this; we re-check defensively so a
// bad address fails fast at construction rather than on every cycle).
func NewTCP(name, address string, interval, timeout time.Duration) (*TCP, error) {
	if _, _, err := net.SplitHostPort(address); err != nil {
		return nil, fmt.Errorf("probe: tcp %q: address %q: %w", name, address, err)
	}
	return &TCP{name: name, address: address, interval: interval, timeout: timeout}, nil
}

func (p *TCP) Family() Family          { return FamilyTCP }
func (p *TCP) Target() string          { return p.name }
func (p *TCP) Interval() time.Duration { return p.interval }

// Probe connects to the target and immediately closes; success requires
// only that the connect complete.
func (p *TCP) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	start := time.Now()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp4", p.address)
	dur := time.Since(start)

	res := Result{
		Family:   FamilyTCP,
		Target:   p.name,
		Time:     start,
		Duration: dur,
	}
	if err != nil {
		res.ErrClass = classifyTCPError(err)
		return res
	}
	_ = conn.Close()
	res.Success = true
	res.Fields = map[string]float64{"connect_seconds": dur.Seconds()}
	return res
}

// classifyTCPError maps a dial error to the fixed ErrClass enum per SPEC
// §4.3: ECONNREFUSED -> refused; deadline -> timeout;
// EHOSTUNREACH/ENETUNREACH -> unreachable; DNS failure -> dns_error; else
// other.
func classifyTCPError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrTimeout
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ErrDNS
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Timeout() {
			return ErrTimeout
		}
		if errors.Is(opErr.Err, syscall.ECONNREFUSED) {
			return ErrRefused
		}
		if errors.Is(opErr.Err, syscall.EHOSTUNREACH) || errors.Is(opErr.Err, syscall.ENETUNREACH) {
			return ErrUnreachable
		}
	}

	return ErrOther
}
