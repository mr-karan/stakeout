// Gateway prober (SPEC.md §4.2). Each cycle it asks a RouteSource for the
// current default gateway and ICMP-echoes it using the same raw-socket
// mechanics as the ICMP family (echoSocket, defined in icmp.go), but on its
// own dedicated socket.
package probe

import (
	"context"
	"fmt"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
)

// Gateway probes the current default-route gateway by ICMP echo. See
// SPEC.md §4.2. Gateway responsiveness gating (never-responsive routers)
// lives in the engine, not here.
type Gateway struct {
	rs       RouteSource
	interval time.Duration
	timeout  time.Duration
	sock     *echoSocket
}

// NewGateway builds a Gateway prober over rs, opening its own raw ICMP
// socket immediately (constructor failure typically means missing
// NET_RAW).
func NewGateway(rs RouteSource, cfg config.GatewayProbe) (*Gateway, error) {
	sock, err := newEchoSocket()
	if err != nil {
		return nil, fmt.Errorf("probe: gateway: opening raw ICMP socket: %w", err)
	}
	return &Gateway{rs: rs, interval: cfg.Interval, timeout: cfg.Timeout, sock: sock}, nil
}

func (g *Gateway) Family() Family          { return FamilyGateway }
func (g *Gateway) Target() string          { return "gateway" }
func (g *Gateway) Interval() time.Duration { return g.interval }

// Probe asks rs for the current default route; with no route it reports
// ErrNoRoute without ever calling that a prober-level error. Otherwise it
// echoes the gateway. Meta carries nothing — the gateway IP is exposed via
// stakeout_default_route_info, not as a probe label.
func (g *Gateway) Probe(ctx context.Context) Result {
	start := time.Now()

	gw, _, ok := g.rs.DefaultRoute()
	if !ok {
		return Result{
			Family:   FamilyGateway,
			Target:   "gateway",
			Time:     start,
			Duration: time.Since(start),
			Success:  false,
			ErrClass: ErrNoRoute,
		}
	}

	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()

	rtt, errClass := g.sock.echo(ctx, gw)
	res := Result{
		Family:   FamilyGateway,
		Target:   "gateway",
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
func (g *Gateway) Close() error {
	return g.sock.Close()
}
