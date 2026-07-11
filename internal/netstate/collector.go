// Collector implementation: polls /proc/net/route and /sys/class/net/<iface>
// for the current default route, link carrier, and interface counters. See
// SPEC.md §5.
package netstate

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// /proc/net/route flag bits (include/uapi/linux/route.h).
const (
	rtfUp      = 0x0001
	rtfGateway = 0x0002
)

// Collector polls procRoot/net/route and sysRoot/class/net/<iface>/* on
// interval, exposing the latest Snapshot in a thread-safe manner. Root paths
// are constructor params so tests can point at fixture directories instead
// of the real /proc and /sys.
type Collector struct {
	procRoot string
	sysRoot  string
	interval time.Duration
	logger   *slog.Logger

	mu       sync.Mutex
	snapshot Snapshot

	hookMu sync.Mutex
	hook   func(kind string)
}

// NewCollector builds a Collector and performs one synchronous collect
// before returning, so DefaultRoute/Snapshot are populated immediately at
// boot (needed for wiring the gateway prober before Run's first tick).
func NewCollector(procRoot, sysRoot string, interval time.Duration, logger *slog.Logger) *Collector {
	if logger == nil {
		logger = slog.Default()
	}
	c := &Collector{
		procRoot: procRoot,
		sysRoot:  sysRoot,
		interval: interval,
		logger:   logger,
	}
	c.collect()
	return c
}

// SetFailureHook registers a callback invoked (with kind "netstate") every
// time a collect cycle fails to parse route/carrier/counter state. Wired to
// metrics.IncDiagFailure in main.
func (c *Collector) SetFailureHook(hook func(kind string)) {
	c.hookMu.Lock()
	c.hook = hook
	c.hookMu.Unlock()
}

func (c *Collector) fireHook(kind string) {
	c.hookMu.Lock()
	hook := c.hook
	c.hookMu.Unlock()
	if hook != nil {
		hook(kind)
	}
}

// Run polls at the configured interval until ctx is done.
func (c *Collector) Run(ctx context.Context) {
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.collect()
		}
	}
}

// Snapshot returns the latest successfully-collected state.
func (c *Collector) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshot
}

// DefaultRoute satisfies probe.RouteSource.
func (c *Collector) DefaultRoute() (netip.Addr, string, bool) {
	snap := c.Snapshot()
	return snap.Gateway, snap.Interface, snap.HasRoute
}

// collect performs one poll cycle. On any parse failure it logs a warning,
// keeps the previous snapshot, and fires the failure hook; it never panics
// and never blocks Run's ticker beyond the read itself.
func (c *Collector) collect() {
	c.mu.Lock()
	prevIface := c.snapshot.Interface
	c.mu.Unlock()

	snap, err := c.readSnapshot(prevIface)
	if err != nil {
		c.logger.Warn("netstate: collect failed, keeping previous snapshot", "error", err)
		c.fireHook("netstate")
		return
	}

	c.mu.Lock()
	c.snapshot = snap
	c.mu.Unlock()
}

// readSnapshot builds a fresh Snapshot from procRoot/sysRoot. prevIface is
// the last-known interface; when the default route has disappeared, carrier
// and counters are still read for prevIface so the PromCollector can keep
// reporting last-known interface counters (SPEC §5).
func (c *Collector) readSnapshot(prevIface string) (Snapshot, error) {
	gw, iface, hasRoute, err := readDefaultRoute(filepath.Join(c.procRoot, "net", "route"))
	if err != nil {
		return Snapshot{}, err
	}

	effectiveIface := iface
	if !hasRoute {
		effectiveIface = prevIface
	}

	snap := Snapshot{
		Time:      time.Now(),
		HasRoute:  hasRoute,
		Gateway:   gw,
		Interface: effectiveIface,
	}

	if effectiveIface == "" {
		return snap, nil
	}

	carrierUp, err := readCarrier(c.sysRoot, effectiveIface)
	if err != nil {
		return Snapshot{}, err
	}
	snap.CarrierUp = carrierUp

	cs, err := readCounters(c.sysRoot, effectiveIface)
	if err != nil {
		return Snapshot{}, err
	}
	snap.RxBytes = cs.rxBytes
	snap.TxBytes = cs.txBytes
	snap.RxErrors = cs.rxErrors
	snap.TxErrors = cs.txErrors
	snap.RxDropped = cs.rxDropped
	snap.TxDropped = cs.txDropped

	return snap, nil
}

// readDefaultRoute parses /proc/net/route, returning the gateway/interface
// of the default route (destination 0.0.0.0, flags RTF_UP|RTF_GATEWAY). If
// multiple candidate routes exist, the one with the lowest metric wins (ties
// keep the first seen). hasRoute is false with a nil error when no default
// route exists — that is a valid state, not a parse failure.
func readDefaultRoute(path string) (gw netip.Addr, iface string, hasRoute bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return netip.Addr{}, "", false, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	type candidate struct {
		iface  string
		gw     netip.Addr
		metric int
	}
	var best *candidate

	scanner := bufio.NewScanner(f)
	lineNo := 0
	if scanner.Scan() {
		lineNo++ // header line, discarded
	}
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			return netip.Addr{}, "", false, fmt.Errorf("%s:%d: expected at least 8 fields, got %d", path, lineNo, len(fields))
		}

		dest, err := strconv.ParseUint(fields[1], 16, 32)
		if err != nil {
			return netip.Addr{}, "", false, fmt.Errorf("%s:%d: destination %q: %w", path, lineNo, fields[1], err)
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil {
			return netip.Addr{}, "", false, fmt.Errorf("%s:%d: flags %q: %w", path, lineNo, fields[3], err)
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			return netip.Addr{}, "", false, fmt.Errorf("%s:%d: metric %q: %w", path, lineNo, fields[6], err)
		}

		if dest != 0 {
			continue // not a default-route entry
		}
		if flags&(rtfUp|rtfGateway) != (rtfUp | rtfGateway) {
			continue // up-but-no-gateway (or down) — not what we report
		}

		gwAddr, err := parseHexIPv4LE(fields[2])
		if err != nil {
			return netip.Addr{}, "", false, fmt.Errorf("%s:%d: gateway %q: %w", path, lineNo, fields[2], err)
		}

		if best == nil || metric < best.metric {
			best = &candidate{iface: fields[0], gw: gwAddr, metric: metric}
		}
	}
	if err := scanner.Err(); err != nil {
		return netip.Addr{}, "", false, fmt.Errorf("scan %s: %w", path, err)
	}
	if best == nil {
		return netip.Addr{}, "", false, nil
	}
	return best.gw, best.iface, true, nil
}

// parseHexIPv4LE decodes an 8-hex-char /proc/net/route address field. The
// kernel writes these as the raw little-endian bytes of the 32-bit address,
// so the byte order must be reversed to get standard network byte order.
func parseHexIPv4LE(s string) (netip.Addr, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(b) != 4 {
		return netip.Addr{}, fmt.Errorf("expected 4 bytes, got %d", len(b))
	}
	return netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}), nil
}

// readCarrier reads /sys/class/net/<iface>/carrier ("0" or "1").
func readCarrier(sysRoot, iface string) (bool, error) {
	p := filepath.Join(sysRoot, "class", "net", iface, "carrier")
	b, err := os.ReadFile(p)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", p, err)
	}
	switch strings.TrimSpace(string(b)) {
	case "1":
		return true, nil
	case "0":
		return false, nil
	default:
		return false, fmt.Errorf("%s: unexpected value %q", p, string(b))
	}
}

type ifaceCounters struct {
	rxBytes, txBytes     uint64
	rxErrors, txErrors   uint64
	rxDropped, txDropped uint64
}

// readCounters reads the six statistics files under
// /sys/class/net/<iface>/statistics/.
func readCounters(sysRoot, iface string) (ifaceCounters, error) {
	dir := filepath.Join(sysRoot, "class", "net", iface, "statistics")

	read := func(name string) (uint64, error) {
		p := filepath.Join(dir, name)
		b, err := os.ReadFile(p)
		if err != nil {
			return 0, fmt.Errorf("read %s: %w", p, err)
		}
		v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse %s: %w", p, err)
		}
		return v, nil
	}

	var cs ifaceCounters
	var err error
	if cs.rxBytes, err = read("rx_bytes"); err != nil {
		return ifaceCounters{}, err
	}
	if cs.txBytes, err = read("tx_bytes"); err != nil {
		return ifaceCounters{}, err
	}
	if cs.rxErrors, err = read("rx_errors"); err != nil {
		return ifaceCounters{}, err
	}
	if cs.txErrors, err = read("tx_errors"); err != nil {
		return ifaceCounters{}, err
	}
	if cs.rxDropped, err = read("rx_dropped"); err != nil {
		return ifaceCounters{}, err
	}
	if cs.txDropped, err = read("tx_dropped"); err != nil {
		return ifaceCounters{}, err
	}
	return cs, nil
}
