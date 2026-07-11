package netstate

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestPromCollector_RoutePresent(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()
	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 0),
	)
	writeIfaceFixture(t, sysRoot, "eth0", true, ifaceCounters{
		rxBytes: 100, txBytes: 200, rxErrors: 1, txErrors: 2, rxDropped: 3, txDropped: 4,
	})

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	reg := prometheus.NewRegistry()
	reg.MustRegister(NewPromCollector(c))

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}

	byName := map[string]string{}
	for _, mf := range mfs {
		byName[mf.GetName()] = mf.String()
	}

	wantMetrics := []string{
		"stakeout_link_up",
		"stakeout_default_route_present",
		"stakeout_default_route_info",
		"stakeout_interface_receive_bytes_total",
		"stakeout_interface_transmit_bytes_total",
		"stakeout_interface_receive_errors_total",
		"stakeout_interface_transmit_errors_total",
		"stakeout_interface_receive_dropped_total",
		"stakeout_interface_transmit_dropped_total",
	}
	for _, name := range wantMetrics {
		if _, ok := byName[name]; !ok {
			t.Errorf("missing metric %s; gathered: %v", name, byName)
		}
	}

	if !contains(byName["stakeout_link_up"], `value:"eth0"`) || !contains(byName["stakeout_link_up"], "gauge:{value:1}") {
		t.Errorf("stakeout_link_up = %s", byName["stakeout_link_up"])
	}
	if !contains(byName["stakeout_default_route_present"], "gauge:{value:1}") {
		t.Errorf("stakeout_default_route_present = %s", byName["stakeout_default_route_present"])
	}
	if !contains(byName["stakeout_default_route_info"], `value:"eth0"`) || !contains(byName["stakeout_default_route_info"], `value:"10.0.2.1"`) {
		t.Errorf("stakeout_default_route_info = %s", byName["stakeout_default_route_info"])
	}
	if !contains(byName["stakeout_interface_receive_bytes_total"], "counter:{value:100}") {
		t.Errorf("stakeout_interface_receive_bytes_total = %s", byName["stakeout_interface_receive_bytes_total"])
	}
}

func TestPromCollector_RouteAbsent_NoInfoMetric(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()
	writeRouteFile(t, procRoot,
		routeLine("eth0", "0002000A", "00000000", "0001", 0), // no default route
	)

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())
	reg := prometheus.NewRegistry()
	reg.MustRegister(NewPromCollector(c))

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "stakeout_default_route_info" {
			t.Errorf("expected stakeout_default_route_info absent, got %s", mf.String())
		}
		if mf.GetName() == "stakeout_default_route_present" {
			if !contains(mf.String(), "gauge:{value:0}") {
				t.Errorf("stakeout_default_route_present = %s, want 0", mf.String())
			}
		}
	}
}

func TestPromCollector_RouteDisappears_KeepsLastKnownInterfaceCounters(t *testing.T) {
	procRoot := t.TempDir()
	sysRoot := t.TempDir()
	writeRouteFile(t, procRoot,
		routeLine("eth0", "00000000", "0102000A", "0003", 0),
	)
	writeIfaceFixture(t, sysRoot, "eth0", true, ifaceCounters{rxBytes: 77})

	c := NewCollector(procRoot, sysRoot, time.Hour, testLogger())

	// Route disappears.
	writeRouteFile(t, procRoot,
		routeLine("eth0", "0002000A", "00000000", "0001", 0),
	)
	c.collect()

	reg := prometheus.NewRegistry()
	reg.MustRegister(NewPromCollector(c))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}

	var sawRxBytes, sawPresentZero, sawInfo bool
	for _, mf := range mfs {
		switch mf.GetName() {
		case "stakeout_interface_receive_bytes_total":
			if contains(mf.String(), "counter:{value:77}") {
				sawRxBytes = true
			}
		case "stakeout_default_route_present":
			if contains(mf.String(), "gauge:{value:0}") {
				sawPresentZero = true
			}
		case "stakeout_default_route_info":
			sawInfo = true
		}
	}
	if !sawRxBytes {
		t.Error("expected last-known interface counters still reported")
	}
	if !sawPresentZero {
		t.Error("expected stakeout_default_route_present == 0")
	}
	if sawInfo {
		t.Error("expected stakeout_default_route_info absent once route disappears")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
