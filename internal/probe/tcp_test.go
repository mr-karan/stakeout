package probe

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestNewTCP_InvalidAddress(t *testing.T) {
	if _, err := NewTCP("bad", "not-a-host-port", time.Second, time.Second); err == nil {
		t.Fatal("expected error for address without a port")
	}
}

func TestTCP_Success(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	p, err := NewTCP("target", ln.Addr().String(), 5*time.Second, time.Second)
	if err != nil {
		t.Fatalf("NewTCP: %v", err)
	}

	res := p.Probe(context.Background())
	if !res.Success {
		t.Fatalf("expected success, got ErrClass=%q", res.ErrClass)
	}
	if res.Family != FamilyTCP || res.Target != "target" {
		t.Errorf("unexpected Family/Target: %+v", res)
	}
	if _, ok := res.Fields["connect_seconds"]; !ok {
		t.Errorf("expected Fields[connect_seconds], got %+v", res.Fields)
	}
}

func TestTCP_Refused(t *testing.T) {
	// Bind and immediately close to get a port nothing is listening on.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	p, err := NewTCP("target", addr, 5*time.Second, time.Second)
	if err != nil {
		t.Fatalf("NewTCP: %v", err)
	}

	res := p.Probe(context.Background())
	if res.Success {
		t.Fatal("expected failure")
	}
	if res.ErrClass != ErrRefused {
		t.Errorf("ErrClass = %q, want %q", res.ErrClass, ErrRefused)
	}
}

func TestTCP_Timeout(t *testing.T) {
	// Use a listener we control but hand Probe a context that is already
	// past its deadline, so DialContext fails with context.DeadlineExceeded
	// without ever touching the network — hermetic per SPEC §13.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	p, err := NewTCP("target", ln.Addr().String(), 5*time.Second, 5*time.Second)
	if err != nil {
		t.Fatalf("NewTCP: %v", err)
	}

	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	res := p.Probe(expiredCtx)
	if res.Success {
		t.Fatal("expected failure")
	}
	if res.ErrClass != ErrTimeout {
		t.Errorf("ErrClass = %q, want %q", res.ErrClass, ErrTimeout)
	}
}
