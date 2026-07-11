package netstate

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testLogger discards output so tests stay quiet.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// routeLine builds one /proc/net/route data line. destHex/gwHex/flagsHex are
// raw hex strings as the kernel writes them (gateway little-endian).
func routeLine(iface, destHex, gwHex, flagsHex string, metric int) string {
	return iface + "\t" + destHex + "\t" + gwHex + "\t" + flagsHex + "\t0\t0\t" +
		itoa(metric) + "\t00000000\t0\t0\t0\n"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

const routeHeader = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"

// writeRouteFile writes procRoot/net/route with the given data lines (header
// prepended automatically).
func writeRouteFile(t *testing.T, procRoot string, lines ...string) {
	t.Helper()
	dir := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := routeHeader
	for _, l := range lines {
		content += l
	}
	if err := os.WriteFile(filepath.Join(dir, "route"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeIfaceFixture writes carrier + the six statistics files for iface
// under sysRoot/class/net/<iface>/.
func writeIfaceFixture(t *testing.T, sysRoot, iface string, carrierUp bool, cs ifaceCounters) {
	t.Helper()
	base := filepath.Join(sysRoot, "class", "net", iface)
	statsDir := filepath.Join(base, "statistics")
	if err := os.MkdirAll(statsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	carrier := "0"
	if carrierUp {
		carrier = "1"
	}
	writeFile(t, filepath.Join(base, "carrier"), carrier)
	writeFile(t, filepath.Join(statsDir, "rx_bytes"), itoa64(cs.rxBytes))
	writeFile(t, filepath.Join(statsDir, "tx_bytes"), itoa64(cs.txBytes))
	writeFile(t, filepath.Join(statsDir, "rx_errors"), itoa64(cs.rxErrors))
	writeFile(t, filepath.Join(statsDir, "tx_errors"), itoa64(cs.txErrors))
	writeFile(t, filepath.Join(statsDir, "rx_dropped"), itoa64(cs.rxDropped))
	writeFile(t, filepath.Join(statsDir, "tx_dropped"), itoa64(cs.txDropped))
}

func itoa64(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollector_RoutePresent(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()

	// gateway hex "0102000A" little-endian -> bytes 01 02 00 0A -> reversed
	// 0A 00 02 01 -> 10.0.2.1
	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 0), // default route
		routeLine("eth0", "0002000A", "00000000", "0001", 0), // directly-connected, not default
	)
	cs := ifaceCounters{rxBytes: 100, txBytes: 200, rxErrors: 1, txErrors: 2, rxDropped: 3, txDropped: 4}
	writeIfaceFixture(t, sysRoot, "eth0", true, cs)

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	snap := c.Snapshot()

	if !snap.HasRoute {
		t.Fatal("expected HasRoute true")
	}
	wantGW := netip.MustParseAddr("10.0.2.1")
	if snap.Gateway != wantGW {
		t.Errorf("Gateway = %v, want %v", snap.Gateway, wantGW)
	}
	if snap.Interface != "eth0" {
		t.Errorf("Interface = %q, want eth0", snap.Interface)
	}
	if !snap.CarrierUp {
		t.Error("expected CarrierUp true")
	}
	if snap.RxBytes != 100 || snap.TxBytes != 200 || snap.RxErrors != 1 || snap.TxErrors != 2 || snap.RxDropped != 3 || snap.TxDropped != 4 {
		t.Errorf("counters mismatch: %+v", snap)
	}

	gw, iface, ok := c.DefaultRoute()
	if !ok || gw != wantGW || iface != "eth0" {
		t.Errorf("DefaultRoute() = %v, %q, %v", gw, iface, ok)
	}
}

func TestCollector_RouteAbsent(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()

	// No default-destination line at all.
	writeRouteFile(t, procRoot,
		routeLine("eth0", "0002000A", "00000000", "0001", 0),
	)

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	snap := c.Snapshot()

	if snap.HasRoute {
		t.Error("expected HasRoute false")
	}
	if snap.Gateway != (netip.Addr{}) {
		t.Errorf("expected zero Gateway, got %v", snap.Gateway)
	}
	if snap.Interface != "" {
		t.Errorf("expected empty Interface (never known), got %q", snap.Interface)
	}

	_, _, ok := c.DefaultRoute()
	if ok {
		t.Error("expected DefaultRoute ok=false")
	}
}

func TestCollector_MultipleRoutes_PicksGatewayFlagged(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()

	// Two entries at destination 0.0.0.0: one UP-only (no gateway bit), one
	// UP|GATEWAY. Must pick the UP|GATEWAY one.
	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "00000000", "0001", 0),   // UP only, no gateway bit
		routeLine("eth1", "00000000", "0203000A", "0003", 100), // UP|GATEWAY
	)
	writeIfaceFixture(t, sysRoot, "eth1", true, ifaceCounters{})

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	snap := c.Snapshot()

	if !snap.HasRoute || snap.Interface != "eth1" {
		t.Fatalf("expected route via eth1, got HasRoute=%v Interface=%q", snap.HasRoute, snap.Interface)
	}
	wantGW := netip.MustParseAddr("10.0.3.2")
	if snap.Gateway != wantGW {
		t.Errorf("Gateway = %v, want %v", snap.Gateway, wantGW)
	}
}

func TestCollector_MultipleRoutes_PicksLowestMetric(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()

	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 200),
		routeLine("eth1", "00000000", "0203000A", "0003", 50),
	)
	writeIfaceFixture(t, sysRoot, "eth1", true, ifaceCounters{})

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	snap := c.Snapshot()

	if snap.Interface != "eth1" {
		t.Errorf("expected lowest-metric route via eth1, got %q", snap.Interface)
	}
}

func TestCollector_CarrierDown(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()

	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 0),
	)
	writeIfaceFixture(t, sysRoot, "eth0", false, ifaceCounters{})

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	if c.Snapshot().CarrierUp {
		t.Error("expected CarrierUp false")
	}
}

func TestCollector_MissingRouteFile_KeepsPreviousAndFiresHook(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()

	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 0),
	)
	writeIfaceFixture(t, sysRoot, "eth0", true, ifaceCounters{rxBytes: 42})

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	prev := c.Snapshot()
	if !prev.HasRoute {
		t.Fatal("setup: expected initial route present")
	}

	var hookKinds []string
	c.SetFailureHook(func(kind string) { hookKinds = append(hookKinds, kind) })

	// Corrupt the fixture: remove the route file entirely.
	if err := os.Remove(filepath.Join(procRoot, "net", "route")); err != nil {
		t.Fatal(err)
	}
	c.collect()

	got := c.Snapshot()
	if got != prev {
		t.Errorf("expected snapshot unchanged after parse failure, got %+v want %+v", got, prev)
	}
	if len(hookKinds) != 1 || hookKinds[0] != "netstate" {
		t.Errorf("hookKinds = %v, want [netstate]", hookKinds)
	}
}

func TestCollector_MissingStatisticsFile_KeepsPreviousAndFiresHook(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()

	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 0),
	)
	writeIfaceFixture(t, sysRoot, "eth0", true, ifaceCounters{rxBytes: 42})

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	prev := c.Snapshot()

	var fired int
	c.SetFailureHook(func(kind string) { fired++ })

	// Remove one statistics file; route parsing still succeeds but counter
	// collection fails, so the whole collect must fail atomically.
	if err := os.Remove(filepath.Join(sysRoot, "class", "net", "eth0", "statistics", "rx_bytes")); err != nil {
		t.Fatal(err)
	}
	c.collect()

	if got := c.Snapshot(); got != prev {
		t.Errorf("expected snapshot unchanged, got %+v want %+v", got, prev)
	}
	if fired != 1 {
		t.Errorf("hook fired %d times, want 1", fired)
	}
}

func TestCollector_RouteDisappears_KeepsLastKnownInterfaceForCounters(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()

	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 0),
	)
	writeIfaceFixture(t, sysRoot, "eth0", true, ifaceCounters{rxBytes: 42})

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	if !c.Snapshot().HasRoute {
		t.Fatal("setup: expected initial route present")
	}

	// Route disappears (rewrite file with no default entry); interface
	// fixture (carrier/counters) stays in place.
	writeRouteFile(t, procRoot,
		routeLine("eth0", "0002000A", "00000000", "0001", 0),
	)
	c.collect()

	snap := c.Snapshot()
	if snap.HasRoute {
		t.Error("expected HasRoute false after route disappears")
	}
	if snap.Interface != "eth0" {
		t.Errorf("expected last-known interface eth0 retained, got %q", snap.Interface)
	}
	if snap.RxBytes != 42 {
		t.Errorf("expected counters still read for last-known interface, got RxBytes=%d", snap.RxBytes)
	}

	_, _, ok := c.DefaultRoute()
	if ok {
		t.Error("expected DefaultRoute ok=false once route disappears")
	}
}

func TestCollector_Run_PollsOnInterval(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()
	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 0),
	)
	writeIfaceFixture(t, sysRoot, "eth0", true, ifaceCounters{})

	c := NewCollector(procRoot, sysRoot, 10*time.Millisecond, testLogger())

	// Change carrier to down; Run's next tick should pick it up.
	writeFile(t, filepath.Join(sysRoot, "class", "net", "eth0", "carrier"), "0")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && c.Snapshot().CarrierUp {
		time.Sleep(5 * time.Millisecond)
	}
	if c.Snapshot().CarrierUp {
		cancel()
		<-done
		t.Fatal("Run did not pick up carrier change within deadline")
	}

	cancel()
	<-done
}
