// ICMP prober (SPEC.md §4.1) plus the shared raw-socket echo mechanics used
// by both ICMP and the gateway prober (§4.2). We do not shell out to ping;
// we speak ICMPv4 directly over a raw socket via golang.org/x/net/icmp.
package probe

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// protoICMP is the IANA protocol number for ICMPv4. golang.org/x/net/icmp
// itself resolves this from an internal (non-importable) package, so we
// pin the well-known value here for use with icmp.ParseMessage.
const protoICMP = 1

// echoPayload is a fixed, non-identifying marker carried in every echo
// request body.
var echoPayload = []byte("stakeout")

// echoSocket is a raw IPv4 ICMP socket shared by the ICMP and gateway
// probers. One echoSocket is held per prober instance and reused across
// cycles; it transparently attempts a single reopen if the underlying
// connection has died.
type echoSocket struct {
	mu   sync.Mutex
	conn *icmp.PacketConn
	id   int
	seq  uint32
}

// newEchoSocket opens a raw IPv4 ICMP socket. Callers without NET_RAW (e.g.
// most dev machines) will get an error here — that is expected and must be
// surfaced as a constructor error, never as a panic or a silently-degraded
// prober.
func newEchoSocket() (*echoSocket, error) {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	return &echoSocket{conn: conn, id: newEchoID()}, nil
}

// newEchoID derives a per-prober-instance salted echo identifier:
// (pid ^ salt) & 0xffff, per SPEC §4.1.
func newEchoID() int {
	var b [2]byte
	salt := 0
	if _, err := rand.Read(b[:]); err == nil {
		salt = int(b[0])<<8 | int(b[1])
	}
	return (os.Getpid() ^ salt) & 0xffff
}

// Close releases the underlying socket. Safe to call more than once.
func (e *echoSocket) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closeLocked()
}

func (e *echoSocket) closeLocked() error {
	if e.conn == nil {
		return nil
	}
	err := e.conn.Close()
	e.conn = nil
	return err
}

// ensureLocked returns the live connection, attempting exactly one reopen if
// a previous failure tore it down. Caller must hold e.mu.
func (e *echoSocket) ensureLocked() (*icmp.PacketConn, error) {
	if e.conn != nil {
		return e.conn, nil
	}
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	e.conn = conn
	return conn, nil
}

// echo sends one ICMP echo request to dst and waits for the matching reply,
// a dest-unreachable, or ctx expiry. Non-matching replies (other probers
// share the host's ICMP namespace) are ignored and reading continues until
// the deadline.
func (e *echoSocket) echo(ctx context.Context, dst netip.Addr) (time.Duration, string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	conn, err := e.ensureLocked()
	if err != nil {
		return 0, ErrOther
	}

	seq := atomic.AddUint32(&e.seq, 1)
	wm := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{ID: e.id, Seq: int(seq), Data: echoPayload},
	}
	wb, err := wm.Marshal(nil)
	if err != nil {
		return 0, ErrOther
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = e.closeLocked() // already returning err; the socket is being torn down anyway
		return 0, ErrOther
	}

	// Abort the pending read promptly if ctx is cancelled before the
	// deadline (e.g. shutdown), without blocking on it in the common case.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	start := time.Now()
	if _, err := conn.WriteTo(wb, &net.IPAddr{IP: dst.AsSlice()}); err != nil {
		_ = e.closeLocked() // already returning err; the socket is being torn down anyway
		if isTimeoutErr(err) {
			return 0, ErrTimeout
		}
		return 0, ErrOther
	}

	buf := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if isTimeoutErr(err) {
				return 0, ErrTimeout
			}
			_ = e.closeLocked() // already returning err; the socket is being torn down anyway
			return 0, ErrOther
		}
		rtt := time.Since(start)

		rm, err := icmp.ParseMessage(protoICMP, buf[:n])
		if err != nil {
			continue // garbage on the shared ICMP namespace; keep listening
		}
		switch rm.Type {
		case ipv4.ICMPTypeEchoReply:
			body, ok := rm.Body.(*icmp.Echo)
			// Truncation is intentional: ICMP's wire Seq field is 16 bits, so
			// comparing the low 16 bits of both sides is the correct match,
			// not an overflow bug.
			if !ok || body.ID != e.id || uint16(body.Seq) != uint16(seq) { //nolint:gosec // G115: intentional 16-bit wraparound comparison, see above
				continue // not our echo; another prober or a stray reply
			}
			return rtt, ErrNone
		case ipv4.ICMPTypeDestinationUnreachable:
			return 0, ErrUnreachable
		default:
			continue
		}
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ICMP probes a single IPv4 literal target by ICMP echo. See SPEC.md §4.1.
type ICMP struct {
	name     string
	addr     netip.Addr
	interval time.Duration
	timeout  time.Duration
	sock     *echoSocket
}

// NewICMP builds an ICMP prober for address (an IPv4 literal), opening its
// own raw ICMP socket immediately. Constructor failure (typically missing
// NET_RAW) must be surfaced to the caller, not deferred to Probe.
func NewICMP(name, address string, interval, timeout time.Duration) (*ICMP, error) {
	addr, err := netip.ParseAddr(address)
	if err != nil || !addr.Is4() {
		return nil, fmt.Errorf("probe: icmp %q: address %q is not an IPv4 literal", name, address)
	}
	sock, err := newEchoSocket()
	if err != nil {
		return nil, fmt.Errorf("probe: icmp %q: opening raw ICMP socket: %w", name, err)
	}
	return &ICMP{name: name, addr: addr, interval: interval, timeout: timeout, sock: sock}, nil
}

func (p *ICMP) Family() Family          { return FamilyICMP }
func (p *ICMP) Target() string          { return p.name }
func (p *ICMP) Interval() time.Duration { return p.interval }

// Probe sends one echo to the target and reports the result. One echo per
// cycle; loss ratio is computed by the engine over the rolling window, not
// here.
func (p *ICMP) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	start := time.Now()
	rtt, errClass := p.sock.echo(ctx, p.addr)
	res := Result{
		Family:   FamilyICMP,
		Target:   p.name,
		Time:     start,
		Duration: time.Since(start),
		Success:  errClass == ErrNone,
		ErrClass: errClass,
	}
	if res.Success {
		res.Fields = map[string]float64{"rtt_seconds": rtt.Seconds()}
	}
	return res
}

// Close releases the underlying raw socket.
func (p *ICMP) Close() error {
	return p.sock.Close()
}
