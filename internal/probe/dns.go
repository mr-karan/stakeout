// DNS prober (SPEC.md §4.4): queries every configured qtype in one cycle
// against a single resolver, retrying over TCP on UDP truncation.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"

	"github.com/mr-karan/stakeout/internal/config"
)

// rcodeSeverity ranks the fixed Meta["rcode"] enum from least to most
// severe, so a cycle that queries multiple qtypes can report the "worst
// rcode seen" (SPEC §4.4) even when different qtypes fail differently.
var rcodeSeverity = map[string]int{
	"NOERROR":  0,
	"NXDOMAIN": 1,
	"REFUSED":  2,
	"OTHER":    3,
	"SERVFAIL": 4,
	"TIMEOUT":  5,
}

// DNS probes a single resolver by querying every configured qtype once per
// cycle. See SPEC.md §4.4.
type DNS struct {
	name       string
	address    string
	group      string
	queryName  string
	queryTypes []uint16
	interval   time.Duration
	timeout    time.Duration

	udp dns.Client
	tcp dns.Client
}

// NewDNS builds a DNS prober against resolver r for queryName across
// queryTypes (each must be "A" or "AAAA"; config validation already
// enforces this — we re-validate defensively at construction).
func NewDNS(r config.DNSResolver, queryName string, queryTypes []string, interval, timeout time.Duration) (*DNS, error) {
	qtypes := make([]uint16, 0, len(queryTypes))
	for _, qt := range queryTypes {
		switch qt {
		case "A":
			qtypes = append(qtypes, dns.TypeA)
		case "AAAA":
			qtypes = append(qtypes, dns.TypeAAAA)
		default:
			return nil, fmt.Errorf("probe: dns %q: unsupported query type %q", r.Name, qt)
		}
	}
	if len(qtypes) == 0 {
		return nil, fmt.Errorf("probe: dns %q: no query types configured", r.Name)
	}

	return &DNS{
		name:       r.Name,
		address:    r.Address,
		group:      r.Group,
		queryName:  queryName,
		queryTypes: qtypes,
		interval:   interval,
		timeout:    timeout,
		udp:        dns.Client{Net: "udp"},
		tcp:        dns.Client{Net: "tcp"},
	}, nil
}

func (p *DNS) Family() Family          { return FamilyDNS }
func (p *DNS) Target() string          { return p.name }
func (p *DNS) Interval() time.Duration { return p.interval }

// Probe queries every configured qtype once. Success requires every qtype
// to come back NOERROR. Duration is the sum of the per-qtype query
// durations (including any TCP retry after truncation). ErrClass is set by
// the FIRST qtype that fails; Meta["rcode"] reports the worst rcode seen
// across all qtypes.
func (p *DNS) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	start := time.Now()
	var total time.Duration
	success := true
	errClass := ErrNone
	errClassSet := false
	worstRcode := "NOERROR"

	for _, qtype := range p.queryTypes {
		rcode, dur, qErrClass, ok := p.query(ctx, qtype)
		total += dur
		if rcodeSeverity[rcode] > rcodeSeverity[worstRcode] {
			worstRcode = rcode
		}
		if !ok {
			success = false
			if !errClassSet {
				errClass = qErrClass
				errClassSet = true
			}
		}
	}

	return Result{
		Family:   FamilyDNS,
		Target:   p.name,
		Time:     start,
		Duration: total,
		Success:  success,
		ErrClass: errClass,
		Fields:   map[string]float64{"duration_seconds": total.Seconds()},
		Meta:     map[string]string{"rcode": worstRcode, "group": p.group},
	}
}

// query runs one qtype, retrying over TCP if the UDP response is truncated.
// It returns the mapped rcode (from the fixed enum), the elapsed duration,
// the Result-level ErrClass this attempt would contribute, and whether it
// counts as a success (rcode NOERROR).
func (p *DNS) query(ctx context.Context, qtype uint16) (rcode string, dur time.Duration, errClass string, ok bool) {
	msg := new(dns.Msg)
	msg.SetQuestion(p.queryName, qtype)
	msg.RecursionDesired = true

	start := time.Now()
	resp, _, err := p.udp.ExchangeContext(ctx, msg, p.address)
	if err != nil {
		return classifyDNSError(err), time.Since(start), classifyDNSErrClass(err), false
	}

	if resp.Truncated {
		tcpResp, _, tcpErr := p.tcp.ExchangeContext(ctx, msg, p.address)
		if tcpErr != nil {
			return classifyDNSError(tcpErr), time.Since(start), classifyDNSErrClass(tcpErr), false
		}
		resp = tcpResp
	}

	dur = time.Since(start)
	rcode = mapRcode(resp.Rcode)
	if resp.Rcode == dns.RcodeSuccess {
		return rcode, dur, ErrNone, true
	}
	return rcode, dur, ErrRcode, false
}

// mapRcode maps a miekg/dns rcode to the fixed Meta["rcode"] enum from
// SPEC §4.4 (NOERROR|NXDOMAIN|SERVFAIL|REFUSED|TIMEOUT|OTHER). TIMEOUT is
// never produced here — it is set directly by classifyDNSError for
// transport-level failures.
func mapRcode(rcode int) string {
	switch rcode {
	case dns.RcodeSuccess:
		return "NOERROR"
	case dns.RcodeNameError:
		return "NXDOMAIN"
	case dns.RcodeServerFailure:
		return "SERVFAIL"
	case dns.RcodeRefused:
		return "REFUSED"
	default:
		return "OTHER"
	}
}

// classifyDNSError maps a transport-level Exchange error to the fixed
// rcode enum's TIMEOUT/OTHER values.
func classifyDNSError(err error) string {
	if isDNSTimeout(err) {
		return "TIMEOUT"
	}
	return "OTHER"
}

// classifyDNSErrClass maps a transport-level Exchange error to the
// Result.ErrClass values SPEC §4.4 allows for DNS (timeout, other; bad_rcode
// is set separately from a parsed response).
func classifyDNSErrClass(err error) string {
	if isDNSTimeout(err) {
		return ErrTimeout
	}
	return ErrOther
}

func isDNSTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
