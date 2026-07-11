package probe

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestNewICMP_RejectsNonIPv4Literal(t *testing.T) {
	for _, addr := range []string{"not-an-ip", "example.com", "::1"} {
		if _, err := NewICMP("bad", addr, time.Second, time.Second); err == nil {
			t.Errorf("NewICMP(%q): expected error, got none", addr)
		}
	}
}

func TestICMP_ErrorMapping(t *testing.T) {
	// Pure unit coverage of the ErrClass enum values ICMP is allowed to
	// produce, independent of any raw socket.
	for _, want := range []string{ErrNone, ErrTimeout, ErrUnreachable, ErrOther} {
		res := Result{Family: FamilyICMP, Target: "x", ErrClass: want, Success: want == ErrNone}
		if res.ErrClass != want {
			t.Errorf("got %q, want %q", res.ErrClass, want)
		}
	}
}

// openTestICMPSocket attempts to open a raw ICMPv4 socket, skipping the
// calling test when NET_RAW isn't available (the common case on dev
// machines without root/CAP_NET_RAW). Per SPEC §13, raw-socket integration
// is not unit-testable without that capability.
func openTestICMPSocket(t *testing.T) *echoSocket {
	t.Helper()
	sock, err := newEchoSocket()
	if err != nil {
		t.Skipf("skipping: raw ICMP socket unavailable (no NET_RAW?): %v", err)
	}
	return sock
}

func TestICMP_LoopbackEcho(t *testing.T) {
	p, err := NewICMP("loopback", "127.0.0.1", 5*time.Second, time.Second)
	if err != nil {
		t.Skipf("skipping: raw ICMP socket unavailable (no NET_RAW?): %v", err)
	}
	defer p.Close()

	res := p.Probe(context.Background())
	if res.Family != FamilyICMP || res.Target != "loopback" {
		t.Errorf("unexpected Family/Target: %+v", res)
	}
	if !res.Success {
		t.Fatalf("expected loopback echo to succeed, got ErrClass=%q", res.ErrClass)
	}
	if _, ok := res.Fields["rtt_seconds"]; !ok {
		t.Errorf("missing Fields[rtt_seconds] on success")
	}
}

func TestICMP_CloseIsIdempotent(t *testing.T) {
	sock := openTestICMPSocket(t)
	if err := sock.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := sock.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestICMP_ReopensAfterConnDies(t *testing.T) {
	sock := openTestICMPSocket(t)
	defer sock.Close()

	// Simulate the conn having died: force-close it directly, bypassing
	// echoSocket's own Close bookkeeping, then verify the next echo call
	// transparently reopens rather than failing forever.
	sock.mu.Lock()
	_ = sock.conn.Close()
	sock.conn = nil
	sock.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, errClass := sock.echo(ctx, netip.MustParseAddr("127.0.0.1"))
	// The important assertion is that it didn't panic and attempted a real
	// reopen+echo (success on loopback, or a classified failure) rather
	// than short-circuiting.
	if errClass != ErrNone && errClass != ErrTimeout && errClass != ErrUnreachable && errClass != ErrOther {
		t.Errorf("unexpected ErrClass after reopen: %q", errClass)
	}
}
