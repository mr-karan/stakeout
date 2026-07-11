package probe

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
)

// fakeRouteSource is a minimal RouteSource for gateway tests.
type fakeRouteSource struct {
	gw    netip.Addr
	iface string
	ok    bool
}

func (f fakeRouteSource) DefaultRoute() (netip.Addr, string, bool) {
	return f.gw, f.iface, f.ok
}

func TestGateway_NoRoute(t *testing.T) {
	rs := fakeRouteSource{ok: false}

	g, err := NewGateway(rs, config.GatewayProbe{Enabled: true, Interval: 5 * time.Second, Timeout: time.Second})
	if err != nil {
		t.Skipf("skipping: raw ICMP socket unavailable (no NET_RAW?): %v", err)
	}
	defer g.Close()

	res := g.Probe(context.Background())
	if res.Success {
		t.Fatal("expected failure when there is no default route")
	}
	if res.ErrClass != ErrNoRoute {
		t.Errorf("ErrClass = %q, want %q", res.ErrClass, ErrNoRoute)
	}
	if res.Family != FamilyGateway || res.Target != "gateway" {
		t.Errorf("unexpected Family/Target: %+v", res)
	}
	if res.Meta != nil {
		t.Errorf("expected nil Meta on no-route, got %+v", res.Meta)
	}
}

func TestGateway_TargetAndFamily(t *testing.T) {
	rs := fakeRouteSource{gw: netip.MustParseAddr("127.0.0.1"), iface: "lo", ok: true}

	g, err := NewGateway(rs, config.GatewayProbe{Enabled: true, Interval: 5 * time.Second, Timeout: time.Second})
	if err != nil {
		t.Skip("skipping: raw ICMP socket unavailable (no NET_RAW?)")
	}
	defer g.Close()

	if g.Family() != FamilyGateway {
		t.Errorf("Family() = %q, want %q", g.Family(), FamilyGateway)
	}
	if g.Target() != "gateway" {
		t.Errorf("Target() = %q, want %q", g.Target(), "gateway")
	}
}

func TestGateway_EchoesCurrentGateway(t *testing.T) {
	// This exercises the live-socket path against loopback, standing in for
	// "the current gateway" — skip gracefully without NET_RAW.
	rs := fakeRouteSource{gw: netip.MustParseAddr("127.0.0.1"), iface: "lo", ok: true}

	g, err := NewGateway(rs, config.GatewayProbe{Enabled: true, Interval: 5 * time.Second, Timeout: time.Second})
	if err != nil {
		t.Skipf("skipping: raw ICMP socket unavailable (no NET_RAW?): %v", err)
	}
	defer g.Close()

	res := g.Probe(context.Background())
	if !res.Success {
		t.Fatalf("expected success echoing loopback, got ErrClass=%q", res.ErrClass)
	}
	if _, ok := res.Fields["rtt_seconds"]; !ok {
		t.Errorf("missing Fields[rtt_seconds] on success")
	}
}
