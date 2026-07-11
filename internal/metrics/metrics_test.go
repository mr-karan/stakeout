package metrics

import (
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/probe"
)

// syntheticTargets stands in for validated config `name` fields. Per SPEC
// §9, target/resolver label values may only come from config names plus the
// literal "gateway".
var syntheticTargets = []string{"cloudflare", "google", "cloudflare-443", "quad9-443", "adguard"}

// dnsRcodes is the fixed rcode enum from SPEC §4.4 (Meta["rcode"]).
var dnsRcodes = []string{"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT", "OTHER"}

// diagKinds is the fixed kind enum for IncDiagFailure (SPEC §8/§9).
var diagKinds = []string{"mtr", "public_ip", "snapshot_write", "netstate"}

var allErrClasses = []string{
	probe.ErrTimeout, probe.ErrRefused, probe.ErrUnreachable, probe.ErrDNS,
	probe.ErrTLS, probe.ErrBadStatus, probe.ErrNoRoute, probe.ErrRcode, probe.ErrOther,
}

func exerciseEverything(t *testing.T, m *Metrics) {
	t.Helper()

	families := []probe.Family{probe.FamilyGateway, probe.FamilyICMP, probe.FamilyTCP, probe.FamilyDNS, probe.FamilyHTTPS}

	for _, fam := range families {
		target := "gateway"
		if fam != probe.FamilyGateway {
			target = syntheticTargets[0]
		}

		// One success per family.
		fields := map[string]float64{}
		if fam == probe.FamilyICMP || fam == probe.FamilyGateway {
			fields["rtt_seconds"] = 0.01
		}
		if fam == probe.FamilyHTTPS {
			for _, phase := range httpsPhases {
				fields[phase+"_seconds"] = 0.02
			}
		}
		meta := map[string]string{}
		if fam == probe.FamilyDNS {
			meta["rcode"] = "NOERROR"
			meta["group"] = "public"
		}
		m.RecordResult(probe.Result{
			Family:  fam,
			Target:  target,
			Success: true,
			Fields:  fields,
			Meta:    meta,
		})

		// One failure per error class, per family.
		for _, class := range allErrClasses {
			m.RecordResult(probe.Result{
				Family:   fam,
				Target:   target,
				Success:  false,
				ErrClass: class,
			})
		}
	}

	// Every DNS rcode value, across the synthetic resolver names.
	for _, target := range syntheticTargets {
		for _, rcode := range dnsRcodes {
			m.RecordResult(probe.Result{
				Family:  probe.FamilyDNS,
				Target:  target,
				Success: rcode == "NOERROR",
				Meta:    map[string]string{"rcode": rcode},
			})
		}
	}

	// Unknown family must be dropped silently, never panic.
	m.RecordResult(probe.Result{Family: probe.Family("bogus"), Target: "whatever", Success: true})

	// Engine hooks, across every fixed enum value.
	for _, st := range []incident.State{incident.StateHealthy, incident.StateDegraded, incident.StateIncident} {
		m.SetState(st)
	}
	for _, c := range incident.Classifications() {
		m.SetIncidentActive(c, true)
		m.SetIncidentActive(c, false)
		m.IncIncident(c)
	}
	for _, target := range syntheticTargets {
		m.SetLossRatio(target, 0.1)
		m.SetJitter(target, 0.02)
	}

	// Diag/netstate hooks, across every fixed kind.
	for _, kind := range diagKinds {
		m.IncDiagFailure(kind)
	}
}

func allowedValues(set []string) map[string]bool {
	m := make(map[string]bool, len(set))
	for _, s := range set {
		m[s] = true
	}
	return m
}

// TestCardinalityInvariants exercises every RecordResult/engine/diag hook
// across the fixed enums and synthetic config names, then asserts every
// label name/value emitted is within the fixed sets from SPEC §9.
func TestCardinalityInvariants(t *testing.T) {
	m := New("test-version", "test-commit")
	exerciseEverything(t, m)

	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("Gather() failed: %v", err)
	}

	allowedFamily := allowedValues([]string{"gateway", "icmp", "tcp", "dns", "https"})
	allowedTarget := allowedValues(append(append([]string{}, syntheticTargets...), "gateway"))
	allowedClass := allowedValues(allErrClasses)
	allowedRcode := allowedValues(dnsRcodes)
	allowedPhase := allowedValues(httpsPhases)
	allowedState := allowedValues([]string{"healthy", "degraded", "incident"})
	allowedClassification := allowedValues([]string{
		"local_network", "wan_outage", "dns_outage", "upstream_failure", "congestion_suspected", "unknown",
	})
	allowedKind := allowedValues(diagKinds)

	checkLabel := func(t *testing.T, metricName, labelName, value string) {
		t.Helper()
		var allowed map[string]bool
		switch labelName {
		case "family":
			allowed = allowedFamily
		case "target", "resolver":
			allowed = allowedTarget
		case "class":
			allowed = allowedClass
		case "rcode":
			allowed = allowedRcode
		case "phase":
			allowed = allowedPhase
		case "state":
			allowed = allowedState
		case "classification":
			allowed = allowedClassification
		case "kind":
			allowed = allowedKind
		case "version", "commit", "goversion":
			return // free-form build metadata, not cardinality-bound
		default:
			t.Errorf("metric %s: unexpected label name %q", metricName, labelName)
			return
		}
		if !allowed[value] {
			t.Errorf("metric %s: label %s has out-of-set value %q", metricName, labelName, value)
		}
	}

	seenMetrics := 0
	for _, mf := range families {
		for _, metric := range mf.GetMetric() {
			seenMetrics++
			for _, lp := range metric.GetLabel() {
				checkLabel(t, mf.GetName(), lp.GetName(), lp.GetValue())
			}
		}
	}
	if seenMetrics == 0 {
		t.Fatal("expected at least one metric series after exercising every hook")
	}
}

// TestRecordResult_UnknownFamilyNeverPanics documents and locks in the drop
// behavior for unrecognized families.
func TestRecordResult_UnknownFamilyNeverPanics(t *testing.T) {
	m := New("v", "c")
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("RecordResult panicked on unknown family: %v", r)
		}
	}()
	m.RecordResult(probe.Result{Family: probe.Family("totally-bogus"), Target: "x", Success: true})

	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("Gather() failed: %v", err)
	}
	for _, mf := range families {
		if mf.GetName() != "stakeout_probe_success" {
			continue
		}
		for _, metric := range mf.GetMetric() {
			for _, lp := range metric.GetLabel() {
				if lp.GetName() == "family" && lp.GetValue() == "totally-bogus" {
					t.Fatal("unknown family leaked into stakeout_probe_success")
				}
			}
		}
	}
}

func TestSetState_ExactlyOneActive(t *testing.T) {
	m := New("v", "c")
	m.SetState(incident.StateDegraded)

	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("Gather() failed: %v", err)
	}
	for _, mf := range families {
		if mf.GetName() != "stakeout_state" {
			continue
		}
		active := 0
		for _, metric := range mf.GetMetric() {
			if metric.GetGauge().GetValue() == 1 {
				active++
			}
		}
		if active != 1 {
			t.Errorf("expected exactly one stakeout_state series == 1, got %d", active)
		}
	}
}

func TestHealthy(t *testing.T) {
	m := New("v", "c")
	if m.Healthy(time.Second) {
		t.Error("Healthy() should be false before any RecordResult call")
	}
	m.RecordResult(probe.Result{Family: probe.FamilyICMP, Target: "cloudflare", Success: true})
	if !m.Healthy(time.Minute) {
		t.Error("Healthy() should be true immediately after RecordResult")
	}
}

func TestPreInitializedSeries(t *testing.T) {
	m := New("v", "c")
	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("Gather() failed: %v", err)
	}

	var incidentActiveCount, incidentsTotalCount, stateCount int
	for _, mf := range families {
		switch mf.GetName() {
		case "stakeout_incident_active":
			incidentActiveCount = len(mf.GetMetric())
		case "stakeout_incidents_total":
			incidentsTotalCount = len(mf.GetMetric())
		case "stakeout_state":
			stateCount = len(mf.GetMetric())
		}
	}
	if incidentActiveCount != 6 {
		t.Errorf("expected 6 pre-initialized stakeout_incident_active series, got %d", incidentActiveCount)
	}
	if incidentsTotalCount != 6 {
		t.Errorf("expected 6 pre-initialized stakeout_incidents_total series, got %d", incidentsTotalCount)
	}
	if stateCount != 3 {
		t.Errorf("expected 3 pre-initialized stakeout_state series, got %d", stateCount)
	}
}
