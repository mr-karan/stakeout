package engine

import (
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
)

func testIncidentsCfg() config.Incidents {
	return config.Incidents{
		EvaluationInterval: 5 * time.Second,
		OpenAfterEvals:     3,
		CloseAfter:         120 * time.Second,
		WindowSize:         60 * time.Second,
		DegradedLossRatio:  0.05,
		IncidentLossRatio:  0.40,
		ElevatedRTT:        150 * time.Millisecond,
		CongestionUtil:     0.70,
	}
}

// tv builds a healthy-by-default targetView; failStreak 0 means "currently
// succeeding".
func tv(target string, failStreak int) targetView {
	return targetView{Family: "test", Target: target, FailStreak: failStreak}
}

func tvRTT(target string, failStreak int, rttMs float64) targetView {
	v := tv(target, failStreak)
	v.HasRTT = true
	v.RTTMs = rttMs
	return v
}

func tvLoss(target string, failStreak int, lossRatio float64) targetView {
	v := tv(target, failStreak)
	v.LossRatio = lossRatio
	return v
}

// healthyView returns a fully-healthy baseline view: link up, route present,
// gateway responsive and healthy, 2 ICMP/TCP/HTTPS targets each, one public
// and one local DNS resolver, all succeeding.
func healthyView() view {
	return view{
		LinkUp:               true,
		HasRoute:             true,
		GatewayEverResponded: true,
		GatewayResponsive:    true,
		Gateway:              tv("gateway", 0),
		ICMP:                 []targetView{tv("icmp-a", 0), tv("icmp-b", 0)},
		TCP:                  []targetView{tv("tcp-a", 0), tv("tcp-b", 0)},
		HTTPS:                []targetView{tv("https-a", 0), tv("https-b", 0)},
		DNSPublic:            []targetView{tv("dns-public", 0)},
		DNSLocal:             []targetView{tv("dns-local", 0)},
	}
}

func hasReason(ev incident.Evidence, code string) bool {
	for _, c := range ev.ReasonCodes {
		if c == code {
			return true
		}
	}
	return false
}

func TestClassify_Rule8_Healthy(t *testing.T) {
	v := healthyView()
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateHealthy {
		t.Fatalf("severity = %v, want healthy", got.Severity)
	}
	if got.Classification != "" {
		t.Fatalf("classification = %q, want empty for healthy", got.Classification)
	}
	if !hasReason(got.Evidence, incident.ReasonGatewayHealthy) {
		t.Fatalf("expected gateway_healthy reason, got %v", got.Evidence.ReasonCodes)
	}
}

func TestClassify_Rule1_CarrierDown(t *testing.T) {
	v := healthyView()
	v.LinkUp = false
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationLocalNetwork {
		t.Fatalf("got %v/%v, want incident/local_network", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceHigh {
		t.Fatalf("confidence = %v, want high", got.Confidence)
	}
	if !hasReason(got.Evidence, incident.ReasonLinkCarrierDown) {
		t.Fatalf("missing link_carrier_down reason: %v", got.Evidence.ReasonCodes)
	}
}

func TestClassify_Rule1_NoRoute(t *testing.T) {
	v := healthyView()
	v.HasRoute = false
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationLocalNetwork {
		t.Fatalf("got %v/%v, want incident/local_network", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceHigh {
		t.Fatalf("confidence = %v, want high", got.Confidence)
	}
	if !hasReason(got.Evidence, incident.ReasonDefaultRouteMissing) {
		t.Fatalf("missing default_route_missing reason: %v", got.Evidence.ReasonCodes)
	}
}

func TestClassify_Rule1_GatewayCorroborated(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.Gateway = tv("gateway", cfg.OpenAfterEvals) // hard-failing
	v.ICMP = []targetView{tv("icmp-a", cfg.OpenAfterEvals), tv("icmp-b", cfg.OpenAfterEvals)}

	got := classify(v, cfg, 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationLocalNetwork {
		t.Fatalf("got %v/%v, want incident/local_network", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceMedium {
		t.Fatalf("confidence = %v, want medium", got.Confidence)
	}
	if !hasReason(got.Evidence, incident.ReasonGatewayFailing) {
		t.Fatalf("missing gateway_failing reason: %v", got.Evidence.ReasonCodes)
	}
}

// Gateway responsiveness gate: a gateway that has never answered must never
// yield local_network on its own, and its failure alone (no other family
// failing) must never do so either.
func TestClassify_GatewayGate_NeverResponsive(t *testing.T) {
	v := healthyView()
	v.GatewayEverResponded = false
	v.GatewayResponsive = false
	v.Gateway = tv("gateway", 999) // "failing" but gated out entirely

	got := classify(v, testIncidentsCfg(), 0)
	if got.Classification == incident.ClassificationLocalNetwork {
		t.Fatalf("gateway_never_responsive must never yield local_network, got %v", got.Classification)
	}
	if got.Severity != incident.StateHealthy {
		t.Fatalf("severity = %v, want healthy (everything else is fine)", got.Severity)
	}
	if !hasReason(got.Evidence, incident.ReasonGatewayNeverResponsive) {
		t.Fatalf("missing gateway_never_responsive reason: %v", got.Evidence.ReasonCodes)
	}
}

func TestClassify_GatewayGate_FailingAloneNotLocalNetwork(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.Gateway = tv("gateway", cfg.OpenAfterEvals) // responsive, hard-failing, but alone

	got := classify(v, cfg, 0)
	if got.Classification == incident.ClassificationLocalNetwork {
		t.Fatalf("gateway failing alone must never yield local_network, got %v", got.Classification)
	}
}

func TestClassify_Rule2_WANOutage_Medium(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.ICMP = []targetView{tv("icmp-a", cfg.OpenAfterEvals), tv("icmp-b", cfg.OpenAfterEvals)}
	v.HTTPS = []targetView{tv("https-a", cfg.OpenAfterEvals), tv("https-b", cfg.OpenAfterEvals)}
	// tcp stays healthy -> only two families failing (icmp+https) -> medium.

	got := classify(v, cfg, 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationWANOutage {
		t.Fatalf("got %v/%v, want incident/wan_outage", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceMedium {
		t.Fatalf("confidence = %v, want medium", got.Confidence)
	}
}

func TestClassify_Rule2_WANOutage_High(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.ICMP = []targetView{tv("icmp-a", cfg.OpenAfterEvals), tv("icmp-b", cfg.OpenAfterEvals)}
	v.TCP = []targetView{tv("tcp-a", cfg.OpenAfterEvals), tv("tcp-b", cfg.OpenAfterEvals)}
	v.HTTPS = []targetView{tv("https-a", cfg.OpenAfterEvals), tv("https-b", cfg.OpenAfterEvals)}

	got := classify(v, cfg, 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationWANOutage {
		t.Fatalf("got %v/%v, want incident/wan_outage", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceHigh {
		t.Fatalf("confidence = %v, want high", got.Confidence)
	}
}

func TestClassify_Rule2_WANOutage_GatewayUngated(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.GatewayEverResponded = false
	v.GatewayResponsive = false
	v.Gateway = targetView{Target: "gateway"}
	v.ICMP = []targetView{tv("icmp-a", cfg.OpenAfterEvals), tv("icmp-b", cfg.OpenAfterEvals)}
	v.TCP = []targetView{tv("tcp-a", cfg.OpenAfterEvals), tv("tcp-b", cfg.OpenAfterEvals)}

	got := classify(v, cfg, 0)
	if got.Classification != incident.ClassificationWANOutage {
		t.Fatalf("classification = %v, want wan_outage even with gateway gated out", got.Classification)
	}
}

func TestClassify_Rule3_DNSOutage(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.DNSPublic = []targetView{tv("cloudflare", cfg.OpenAfterEvals), tv("google", cfg.OpenAfterEvals)}

	got := classify(v, cfg, 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationDNSOutage {
		t.Fatalf("got %v/%v, want incident/dns_outage", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceMedium {
		t.Fatalf("confidence = %v, want medium (local resolver still healthy)", got.Confidence)
	}

	v.DNSLocal = []targetView{tv("adguard", cfg.OpenAfterEvals)}
	got = classify(v, cfg, 0)
	if got.Confidence != incident.ConfidenceHigh {
		t.Fatalf("confidence = %v, want high when local resolver also failing", got.Confidence)
	}
}

// The AdGuard case (SPEC §6.3/§14.2): only the local-group resolver fails ->
// upstream_failure, never dns_outage, because the local path (e.g. a VPN or
// tunnel hop) is not independent.
func TestClassify_Rule3_AdGuardOnlyFailure_IsUpstreamFailure(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.DNSLocal = []targetView{tv("adguard", cfg.OpenAfterEvals)}

	got := classify(v, cfg, 0)
	if got.Classification == incident.ClassificationDNSOutage {
		t.Fatalf("local-only DNS failure must never be classified dns_outage")
	}
	if got.Classification != incident.ClassificationUpstreamFailure {
		t.Fatalf("classification = %v, want upstream_failure", got.Classification)
	}
	if got.Severity != incident.StateIncident {
		t.Fatalf("severity = %v, want incident", got.Severity)
	}
}

func TestClassify_Rule4_UpstreamFailure(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.TCP = []targetView{tv("tcp-a", cfg.OpenAfterEvals), tv("tcp-b", 0)}

	got := classify(v, cfg, 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationUpstreamFailure {
		t.Fatalf("got %v/%v, want incident/upstream_failure", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceMedium {
		t.Fatalf("confidence = %v, want medium", got.Confidence)
	}
}

func TestClassify_Rule4_UpstreamFailure_HighConfidenceLongStreak(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.TCP = []targetView{tv("tcp-a", 2*cfg.OpenAfterEvals), tv("tcp-b", 0)}

	got := classify(v, cfg, 0)
	if got.Classification != incident.ClassificationUpstreamFailure {
		t.Fatalf("classification = %v, want upstream_failure", got.Classification)
	}
	if got.Confidence != incident.ConfidenceHigh {
		t.Fatalf("confidence = %v, want high for a long streak", got.Confidence)
	}
}

func TestClassify_Rule5_CongestionSuspected_Degraded(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.ThroughputMbps = 80
	v.ICMP = []targetView{tvRTT("icmp-a", 0, 200), tvRTT("icmp-b", 0, 210)}

	got := classify(v, cfg, 100)
	if got.Severity != incident.StateDegraded || got.Classification != incident.ClassificationCongestionSuspected {
		t.Fatalf("got %v/%v, want degraded/congestion_suspected", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceLow {
		t.Fatalf("confidence = %v, want low", got.Confidence)
	}
	if !hasReason(got.Evidence, incident.ReasonHighThroughput) || !hasReason(got.Evidence, incident.ReasonElevatedRTT) {
		t.Fatalf("missing high_throughput/elevated_rtt reasons: %v", got.Evidence.ReasonCodes)
	}
}

func TestClassify_Rule5_CongestionSuspected_EscalatesToIncidentOnSevereLoss(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.ThroughputMbps = 80
	v.ICMP = []targetView{tvLoss("icmp-a", 0, 0.5), tvLoss("icmp-b", 0, 0.5)}

	got := classify(v, cfg, 100)
	if got.Severity != incident.StateIncident {
		t.Fatalf("severity = %v, want incident once ≥2 ICMP targets cross incident_loss_ratio", got.Severity)
	}
	if got.Classification != incident.ClassificationCongestionSuspected {
		t.Fatalf("classification = %v, want congestion_suspected even at incident severity", got.Classification)
	}
	if got.Confidence != incident.ConfidenceLow {
		t.Fatalf("confidence = %v, want low (always, per spec)", got.Confidence)
	}
}

func TestClassify_Rule5_RequiresCapacityConfigured(t *testing.T) {
	v := healthyView()
	v.ThroughputMbps = 1000 // huge, but capacity is 0 (disabled)
	v.ICMP = []targetView{tvRTT("icmp-a", 0, 500), tvRTT("icmp-b", 0, 500)}

	got := classify(v, testIncidentsCfg(), 0)
	if got.Classification == incident.ClassificationCongestionSuspected {
		t.Fatalf("congestion_suspected must require capacity_mbps > 0")
	}
}

func TestClassify_Rule6_Degraded_SingleTargetBelowHard(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.TCP = []targetView{tv("tcp-a", 1), tv("tcp-b", 0)} // failing, but below open_after_evals

	got := classify(v, cfg, 0)
	if got.Severity != incident.StateDegraded || got.Classification != incident.ClassificationUnknown {
		t.Fatalf("got %v/%v, want degraded/unknown", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceLow {
		t.Fatalf("confidence = %v, want low", got.Confidence)
	}
}

func TestClassify_Rule6_Degraded_LossRatioOnWANTarget(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.ICMP = []targetView{tvLoss("icmp-a", 0, 0.10), tv("icmp-b", 0)}

	got := classify(v, cfg, 0)
	if got.Severity != incident.StateDegraded || got.Classification != incident.ClassificationUnknown {
		t.Fatalf("got %v/%v, want degraded/unknown", got.Severity, got.Classification)
	}
}

func TestClassify_Rule7_UnknownIncident_MultipleFamiliesFailing(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	// tcp + https fully hard-failing; icmp/dns healthy; controls not
	// healthy (only icmp counts) so rules 3/4 don't apply, and icmp isn't
	// failing so rule 2 doesn't apply either.
	v.TCP = []targetView{tv("tcp-a", cfg.OpenAfterEvals), tv("tcp-b", cfg.OpenAfterEvals)}
	v.HTTPS = []targetView{tv("https-a", cfg.OpenAfterEvals), tv("https-b", cfg.OpenAfterEvals)}

	got := classify(v, cfg, 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationUnknown {
		t.Fatalf("got %v/%v, want incident/unknown", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceLow {
		t.Fatalf("confidence = %v, want low", got.Confidence)
	}
	if !hasReason(got.Evidence, incident.ReasonInsufficientEvidence) {
		t.Fatalf("missing insufficient_evidence reason: %v", got.Evidence.ReasonCodes)
	}
}

func TestClassify_EvidenceIncludesFailingAndRepresentativeProbes(t *testing.T) {
	cfg := testIncidentsCfg()
	v := healthyView()
	v.TCP = []targetView{tv("tcp-a", cfg.OpenAfterEvals), tv("tcp-b", 0)}

	got := classify(v, cfg, 0)
	byTarget := map[string]bool{}
	for _, p := range got.Evidence.Probes {
		byTarget[p.Target] = true
	}
	if !byTarget["gateway"] {
		t.Fatalf("evidence probes must always include gateway: %+v", got.Evidence.Probes)
	}
	if !byTarget["tcp-a"] {
		t.Fatalf("evidence probes must include the failing target: %+v", got.Evidence.Probes)
	}
	if !byTarget["icmp-a"] {
		t.Fatalf("evidence probes must include a representative for every family: %+v", got.Evidence.Probes)
	}
}

func TestClassify_Rule5b_HTTPSFamilyDark_UnknownIncident(t *testing.T) {
	v := healthyView()
	v.HTTPS = []targetView{
		{Family: "https", Target: "https-a", FailStreak: 3, LastErrClass: "tls_error"},
		{Family: "https", Target: "https-b", FailStreak: 3, LastErrClass: "timeout"},
	}
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationUnknown {
		t.Fatalf("got %v/%v, want incident/unknown", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceLow {
		t.Fatalf("confidence = %v, want low", got.Confidence)
	}
	if !hasReason(got.Evidence, incident.ReasonHTTPSFailing) || !hasReason(got.Evidence, incident.ReasonControlsHealthy) {
		t.Fatalf("missing expected reasons: %v", got.Evidence.ReasonCodes)
	}
	if got.Evidence.Note == "" {
		t.Fatal("expected explanatory evidence note")
	}
}

func TestClassify_Rule5b_HTTPSFamilyDark_AllDNSError_IsDNSOutage(t *testing.T) {
	v := healthyView()
	v.HTTPS = []targetView{
		{Family: "https", Target: "https-a", FailStreak: 3, LastErrClass: "dns_error"},
		{Family: "https", Target: "https-b", FailStreak: 4, LastErrClass: "dns_error"},
	}
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationDNSOutage {
		t.Fatalf("got %v/%v, want incident/dns_outage", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceLow {
		t.Fatalf("confidence = %v, want low (system-resolver hypothesis)", got.Confidence)
	}
	if !hasReason(got.Evidence, incident.ReasonDNSHealthy) {
		t.Fatalf("missing dns_healthy reason: %v", got.Evidence.ReasonCodes)
	}
	if got.Evidence.Note == "" {
		t.Fatal("expected system-resolver note")
	}
}

func TestClassify_Rule5b_TCPFamilyDark_UnknownIncident(t *testing.T) {
	v := healthyView()
	v.TCP = []targetView{
		{Family: "tcp", Target: "tcp-a", FailStreak: 3, LastErrClass: "timeout"},
		{Family: "tcp", Target: "tcp-b", FailStreak: 3, LastErrClass: "refused"},
	}
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationUnknown {
		t.Fatalf("got %v/%v, want incident/unknown", got.Severity, got.Classification)
	}
	if !hasReason(got.Evidence, incident.ReasonWANTCPFailing) {
		t.Fatalf("missing wan_tcp_failing reason: %v", got.Evidence.ReasonCodes)
	}
}

func TestClassify_Rule5b_ICMPFamilyDark_UnknownIncident(t *testing.T) {
	v := healthyView()
	v.ICMP = []targetView{
		{Family: "icmp", Target: "icmp-a", FailStreak: 3, LastErrClass: "timeout"},
		{Family: "icmp", Target: "icmp-b", FailStreak: 3, LastErrClass: "timeout"},
	}
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationUnknown {
		t.Fatalf("got %v/%v, want incident/unknown", got.Severity, got.Classification)
	}
	if !hasReason(got.Evidence, incident.ReasonWANICMPFailing) {
		t.Fatalf("missing wan_icmp_failing reason: %v", got.Evidence.ReasonCodes)
	}
}

func TestClassify_Rule5b_CongestionPreemptsICMPFamilyDark(t *testing.T) {
	v := healthyView()
	v.ICMP = []targetView{
		{Family: "icmp", Target: "icmp-a", FailStreak: 3, LossRatio: 1.0, LastErrClass: "timeout"},
		{Family: "icmp", Target: "icmp-b", FailStreak: 3, LossRatio: 1.0, LastErrClass: "timeout"},
	}
	v.ThroughputMbps = 90
	got := classify(v, testIncidentsCfg(), 100)
	if got.Classification != incident.ClassificationCongestionSuspected {
		t.Fatalf("classification = %v, want congestion_suspected (rule 5 must preempt 5b under high throughput)", got.Classification)
	}
}

func TestClassify_Rule5b_LocalDNSFamilyDark_UpstreamFailure(t *testing.T) {
	v := healthyView()
	v.DNSLocal = []targetView{
		{Family: "dns", Target: "adguard-a", Group: "local", FailStreak: 3, LastErrClass: "timeout"},
		{Family: "dns", Target: "adguard-b", Group: "local", FailStreak: 3, LastErrClass: "timeout"},
	}
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateIncident || got.Classification != incident.ClassificationUpstreamFailure {
		t.Fatalf("got %v/%v, want incident/upstream_failure", got.Severity, got.Classification)
	}
	if got.Confidence != incident.ConfidenceMedium {
		t.Fatalf("confidence = %v, want medium", got.Confidence)
	}
}

func TestClassify_Rule6_SafetyNet_LeftoverHardFailingIsDegraded(t *testing.T) {
	// One hard-failing target in each of two families: no family is fully
	// dark (rules 2/5b/7 don't match), more than one target fails (rule 4
	// doesn't match) — but reporting "healthy" would hide two hard-down
	// targets. The rule-6 safety net must report degraded/unknown.
	v := healthyView()
	v.ICMP[0].FailStreak = 5
	v.HTTPS[0].FailStreak = 5
	got := classify(v, testIncidentsCfg(), 0)
	if got.Severity != incident.StateDegraded || got.Classification != incident.ClassificationUnknown {
		t.Fatalf("got %v/%v, want degraded/unknown", got.Severity, got.Classification)
	}
	if !hasReason(got.Evidence, incident.ReasonSingleTargetFailing) {
		t.Fatalf("missing single_target_failing reason: %v", got.Evidence.ReasonCodes)
	}
}
