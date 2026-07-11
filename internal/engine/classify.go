package engine

import (
	"sort"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/probe"
)

// targetView is one target's rolling-window summary, as seen by the
// classifier. It is built from a targetWindow but carries no pointer back
// to engine state — classify must stay a pure function of its inputs.
type targetView struct {
	Family       string
	Target       string
	Group        string // DNS resolver group; "" for every other family
	FailStreak   int
	LossRatio    float64
	HasRTT       bool
	RTTMs        float64
	LastErrClass string
}

// view is the full input to classify: every target's summary plus netstate
// and throughput. Built fresh each evaluation in engine.go's buildView.
type view struct {
	Now      time.Time
	LinkUp   bool
	HasRoute bool

	// GatewayEverResponded/GatewayResponsive implement the SPEC §6.3
	// responsiveness gate: a gateway that has never answered, or hasn't
	// answered in the last 10 minutes, is excluded from every rule.
	GatewayEverResponded bool
	GatewayResponsive    bool
	Gateway              targetView

	ICMP      []targetView
	TCP       []targetView
	HTTPS     []targetView
	DNSPublic []targetView
	DNSLocal  []targetView

	ThroughputMbps float64
}

// verdict is the classifier's pure output for one evaluation.
type verdict struct {
	Severity       incident.State
	Classification incident.Classification
	Confidence     incident.Confidence
	Evidence       incident.Evidence
}

// classify is the SPEC §6.3 rule engine: a pure function, no I/O, no engine
// state. Rules are evaluated in priority order; the first match wins.
func classify(v view, cfg config.Incidents, capacityMbps float64) verdict {
	// Gateway responsiveness gate (SPEC §6.3): a gateway that has never
	// answered — or hasn't answered within the last 10 minutes — is
	// "gated out": its ICMP evidence must never drive a rule, and lack of
	// gateway ICMP alone must never yield local_network. We fold "never
	// responded" and "stale (>10min since last success)" into the same
	// gwGated flag and the same gateway_never_responsive reason code:
	// SPEC §6.1's reason-code enum has no separate code for "was
	// responsive once but has gone stale", and both cases are excluded
	// from the rules identically, so one code covers both. (Interpretation.)
	gwGated := !v.GatewayEverResponded || !v.GatewayResponsive
	gwHardFailing := !gwGated && hardFailing(v.Gateway, cfg)
	gwCode := incident.ReasonGatewayNeverResponsive
	if !gwGated {
		if gwHardFailing {
			gwCode = incident.ReasonGatewayFailing
		} else {
			gwCode = incident.ReasonGatewayHealthy
		}
	}

	icmpAllFailing := familyFailingAll(v.ICMP, cfg)
	tcpAllFailing := familyFailingAll(v.TCP, cfg)
	httpsAllFailing := familyFailingAll(v.HTTPS, cfg)
	dnsPublicAllFailing := familyFailingAll(v.DNSPublic, cfg)
	dnsLocalAllFailing := familyFailingAll(v.DNSLocal, cfg)
	icmpHardCount := countHardFailing(v.ICMP, cfg)
	ctrlsHealthy := controlsHealthy(v, cfg)

	// Rule 1: local_network.
	if !v.LinkUp {
		return verdict{
			Severity:       incident.StateIncident,
			Classification: incident.ClassificationLocalNetwork,
			Confidence:     incident.ConfidenceHigh,
			Evidence:       buildEvidence(v, []string{incident.ReasonLinkCarrierDown, gwCode}),
		}
	}
	if !v.HasRoute {
		return verdict{
			Severity:       incident.StateIncident,
			Classification: incident.ClassificationLocalNetwork,
			Confidence:     incident.ConfidenceHigh,
			Evidence:       buildEvidence(v, []string{incident.ReasonDefaultRouteMissing, gwCode}),
		}
	}
	if !gwGated && gwHardFailing {
		otherFamilyFailing := icmpAllFailing || tcpAllFailing || httpsAllFailing || (dnsPublicAllFailing && dnsLocalAllFailing)
		if otherFamilyFailing {
			reasons := []string{incident.ReasonGatewayFailing}
			reasons = appendFailingReasons(reasons, icmpAllFailing, tcpAllFailing, httpsAllFailing, dnsPublicAllFailing, dnsLocalAllFailing)
			return verdict{
				Severity:       incident.StateIncident,
				Classification: incident.ClassificationLocalNetwork,
				Confidence:     incident.ConfidenceMedium,
				Evidence:       buildEvidence(v, reasons),
			}
		}
	}

	// Rule 2: wan_outage.
	gatewayOKorUngated := gwGated || !gwHardFailing
	if gatewayOKorUngated && icmpHardCount >= 2 && (httpsAllFailing || tcpAllFailing) {
		conf := incident.ConfidenceMedium
		if icmpAllFailing && httpsAllFailing && tcpAllFailing {
			conf = incident.ConfidenceHigh
		}
		reasons := []string{incident.ReasonWANICMPFailing}
		if httpsAllFailing {
			reasons = append(reasons, incident.ReasonHTTPSFailing)
		}
		if tcpAllFailing {
			reasons = append(reasons, incident.ReasonWANTCPFailing)
		}
		reasons = append(reasons, gwCode)
		return verdict{
			Severity:       incident.StateIncident,
			Classification: incident.ClassificationWANOutage,
			Confidence:     conf,
			Evidence:       buildEvidence(v, reasons),
		}
	}

	// Rule 3: dns_outage. The local-resolver-over-VPN case (SPEC §6.3,
	// §14.2): if only the local-group resolver fails, dnsPublicAllFailing
	// is false and this rule does not match — rule 4 (upstream_failure)
	// picks it up instead, correctly, since it's a single non-independent
	// target failing.
	if dnsPublicAllFailing && ctrlsHealthy {
		conf := incident.ConfidenceMedium
		reasons := []string{incident.ReasonDNSPublicFailing, incident.ReasonControlsHealthy}
		if dnsLocalAllFailing {
			conf = incident.ConfidenceHigh
			reasons = append(reasons, incident.ReasonDNSLocalFailing)
		}
		return verdict{
			Severity:       incident.StateIncident,
			Classification: incident.ClassificationDNSOutage,
			Confidence:     conf,
			Evidence:       buildEvidence(v, reasons),
		}
	}

	// Rule 4: upstream_failure.
	if only, ok := exactlyOneNonGatewayFailing(v, cfg); ok && ctrlsHealthy {
		conf := incident.ConfidenceMedium
		if only.FailStreak >= 2*cfg.OpenAfterEvals {
			conf = incident.ConfidenceHigh
		}
		reasons := []string{incident.ReasonSingleTargetFailing, incident.ReasonControlsHealthy}
		return verdict{
			Severity:       incident.StateIncident,
			Classification: incident.ClassificationUpstreamFailure,
			Confidence:     conf,
			Evidence:       buildEvidence(v, reasons),
		}
	}

	// Rule 5: congestion_suspected (degraded, or incident on severe loss —
	// but the classification always stays congestion_suspected).
	if capacityMbps > 0 && v.ThroughputMbps >= cfg.CongestionUtil*capacityMbps {
		medianRTT, haveRTT := medianRTTMs(v.ICMP)
		elevatedRTT := haveRTT && medianRTT > float64(cfg.ElevatedRTT)/float64(time.Millisecond)
		anyLoss := anyLossRatioGT(v.ICMP, cfg.DegradedLossRatio)
		if elevatedRTT || anyLoss {
			reasons := []string{incident.ReasonHighThroughput}
			if elevatedRTT {
				reasons = append(reasons, incident.ReasonElevatedRTT)
			}
			if anyLoss {
				reasons = append(reasons, incident.ReasonElevatedLoss)
			}
			sev := incident.StateDegraded
			if countLossRatioGE(v.ICMP, cfg.IncidentLossRatio) >= 2 {
				sev = incident.StateIncident
			}
			return verdict{
				Severity:       sev,
				Classification: incident.ClassificationCongestionSuspected,
				Confidence:     incident.ConfidenceLow,
				Evidence:       buildEvidence(v, reasons),
			}
		}
	}

	// Rule 5b: single-family outage (SPEC §6.3 rule 5b). An entire probe
	// family going dark while the independent controls stay healthy matches
	// no rule above — rule 4 needs exactly ONE failing target, rule 7 needs
	// ≥2 failing FAMILIES — and would otherwise fall through to healthy,
	// silently masking e.g. a port-443 block or an ICMP filter. The evidence
	// supports "this family's path is broken" and nothing stronger, so the
	// verdict is a low-confidence incident. Special case: every HTTPS target
	// failing at DNS resolution while the directly-probed resolvers answer
	// points at the SYSTEM resolver path (HTTPS probes resolve through the
	// host resolver, not the probed ones) and is classified dns_outage.
	// This rule sits after rule 5 so that genuine saturation (all-ICMP loss
	// under high throughput) still classifies as congestion_suspected.
	if !dnsPublicAllFailing && ctrlsHealthy {
		if !dnsLocalAllFailing {
			if reason, targets, ok := singleFamilyDark(v, icmpAllFailing, tcpAllFailing, httpsAllFailing); ok {
				if reason == incident.ReasonHTTPSFailing && allErrClass(targets, probe.ErrDNS) {
					ev := buildEvidence(v, []string{incident.ReasonHTTPSFailing, incident.ReasonDNSHealthy, incident.ReasonControlsHealthy})
					ev.Note = "all HTTPS targets fail at DNS resolution while directly-probed resolvers answer; system resolver path suspected"
					return verdict{
						Severity:       incident.StateIncident,
						Classification: incident.ClassificationDNSOutage,
						Confidence:     incident.ConfidenceLow,
						Evidence:       ev,
					}
				}
				ev := buildEvidence(v, []string{reason, incident.ReasonControlsHealthy, incident.ReasonInsufficientEvidence})
				ev.Note = "one probe family fully failing while independent controls are healthy; cause ambiguous (filtering, path, or family-specific outage)"
				return verdict{
					Severity:       incident.StateIncident,
					Classification: incident.ClassificationUnknown,
					Confidence:     incident.ConfidenceLow,
					Evidence:       ev,
				}
			}
		} else if !icmpAllFailing && !tcpAllFailing && !httpsAllFailing && len(v.DNSLocal) >= 2 {
			// The local (non-independent) resolver group fully failing with
			// ≥2 resolvers: rule 4 handles the single-resolver case; this is
			// its family-sized sibling. The local path (e.g. a resolver
			// reached over a VPN/tunnel) is one provider, so upstream_failure
			// fits.
			return verdict{
				Severity:       incident.StateIncident,
				Classification: incident.ClassificationUpstreamFailure,
				Confidence:     incident.ConfidenceMedium,
				Evidence:       buildEvidence(v, []string{incident.ReasonDNSLocalFailing, incident.ReasonControlsHealthy}),
			}
		}
	}

	// Rule 6: degraded/unknown. "WAN target" is read as any non-gateway,
	// non-DNS target (icmp/tcp/https) — DNS failures are covered by rules
	// 3/4/7 above, and the gateway is excluded by the responsiveness gate
	// throughout. (Interpretation.) The loss-ratio check excludes targets
	// that are already hard-failing: a hard-failing target's window is
	// necessarily very lossy (fail streak ≥ open_after_evals inside a
	// window of ≥4 slots), so without this exclusion rule 6 would swallow
	// every multi-family hard-failure case before rule 7 ever got a
	// chance — rule 6 is meant for intermittent/partial loss on an
	// otherwise-succeeding target, not as a catch-all for hard failures.
	// (Interpretation.)
	wan := combined(v.ICMP, v.TCP, v.HTTPS)
	if anyLossRatioGENotHard(wan, cfg.DegradedLossRatio, cfg) || anySingleTargetBelowHard(v, cfg) {
		return verdict{
			Severity:       incident.StateDegraded,
			Classification: incident.ClassificationUnknown,
			Confidence:     incident.ConfidenceLow,
			Evidence:       buildEvidence(v, []string{incident.ReasonElevatedLoss}),
		}
	}

	// Rule 7: honest unknown incident — multiple families failing in a
	// pattern none of the rules above matched (most commonly: the gateway
	// gate excluded gateway evidence while ≥2 other families are down in a
	// combination rule 2 doesn't cover, e.g. dns+tcp with <2 ICMP targets
	// failing).
	failingFamilies := 0
	if icmpAllFailing {
		failingFamilies++
	}
	if tcpAllFailing {
		failingFamilies++
	}
	if httpsAllFailing {
		failingFamilies++
	}
	if dnsPublicAllFailing || dnsLocalAllFailing {
		failingFamilies++
	}
	if failingFamilies >= 2 {
		reasons := []string{incident.ReasonInsufficientEvidence}
		reasons = appendFailingReasons(reasons, icmpAllFailing, tcpAllFailing, httpsAllFailing, dnsPublicAllFailing, dnsLocalAllFailing)
		return verdict{
			Severity:       incident.StateIncident,
			Classification: incident.ClassificationUnknown,
			Confidence:     incident.ConfidenceLow,
			Evidence:       buildEvidence(v, reasons),
		}
	}

	// Rule 7b — safety net: if any non-gateway target is still hard-failing
	// here, no coherent incident pattern matched (rules 1–7), but "healthy"
	// would be a lie — report degraded/unknown so the failure stays visible.
	if countHardFailing(combined(wan, v.DNSPublic, v.DNSLocal), cfg) > 0 {
		return verdict{
			Severity:       incident.StateDegraded,
			Classification: incident.ClassificationUnknown,
			Confidence:     incident.ConfidenceLow,
			Evidence:       buildEvidence(v, []string{incident.ReasonSingleTargetFailing}),
		}
	}

	// Rule 8: healthy.
	reasons := []string{gwCode}
	if !icmpAllFailing {
		reasons = append(reasons, incident.ReasonWANICMPHealthy)
	}
	if !tcpAllFailing {
		reasons = append(reasons, incident.ReasonWANTCPHealthy)
	}
	if !httpsAllFailing {
		reasons = append(reasons, incident.ReasonHTTPSHealthy)
	}
	if !dnsPublicAllFailing && !dnsLocalAllFailing {
		reasons = append(reasons, incident.ReasonDNSHealthy)
	}
	return verdict{
		Severity: incident.StateHealthy,
		Evidence: buildEvidence(v, reasons),
	}
}

func appendFailingReasons(reasons []string, icmp, tcp, https, dnsPublic, dnsLocal bool) []string {
	if icmp {
		reasons = append(reasons, incident.ReasonWANICMPFailing)
	}
	if tcp {
		reasons = append(reasons, incident.ReasonWANTCPFailing)
	}
	if https {
		reasons = append(reasons, incident.ReasonHTTPSFailing)
	}
	if dnsPublic {
		reasons = append(reasons, incident.ReasonDNSPublicFailing)
	}
	if dnsLocal {
		reasons = append(reasons, incident.ReasonDNSLocalFailing)
	}
	return reasons
}

// singleFamilyDark reports the one control family (icmp/tcp/https) that is
// entirely hard-failing, if and only if exactly one of the three is.
func singleFamilyDark(v view, icmpAllFailing, tcpAllFailing, httpsAllFailing bool) (reason string, targets []targetView, ok bool) {
	fams := []struct {
		failing bool
		list    []targetView
		reason  string
	}{
		{icmpAllFailing, v.ICMP, incident.ReasonWANICMPFailing},
		{tcpAllFailing, v.TCP, incident.ReasonWANTCPFailing},
		{httpsAllFailing, v.HTTPS, incident.ReasonHTTPSFailing},
	}
	n := 0
	for _, f := range fams {
		if f.failing {
			n++
			reason, targets = f.reason, f.list
		}
	}
	return reason, targets, n == 1
}

// allErrClass reports whether every target's last error class is class.
func allErrClass(list []targetView, class string) bool {
	for _, tv := range list {
		if tv.LastErrClass != class {
			return false
		}
	}
	return len(list) > 0
}

// hardFailing reports whether tv's fail streak has reached the
// open_after_evals threshold (SPEC §6.3's definition of "hard-failing").
func hardFailing(tv targetView, cfg config.Incidents) bool {
	return tv.FailStreak >= cfg.OpenAfterEvals
}

// familyFailingAll reports whether every target in the family is
// hard-failing. A family with no configured targets is never "failing"
// (vacuous truth would produce false positives for e.g. an empty local-DNS
// group).
func familyFailingAll(list []targetView, cfg config.Incidents) bool {
	if len(list) == 0 {
		return false
	}
	for _, tv := range list {
		if !hardFailing(tv, cfg) {
			return false
		}
	}
	return true
}

func countHardFailing(list []targetView, cfg config.Incidents) int {
	n := 0
	for _, tv := range list {
		if hardFailing(tv, cfg) {
			n++
		}
	}
	return n
}

// majoritySucceeding reports whether a strict majority of the family's
// targets are currently succeeding (fail streak 0).
func majoritySucceeding(list []targetView, cfg config.Incidents) bool {
	if len(list) == 0 {
		return false
	}
	succeeding := 0
	for _, tv := range list {
		if tv.FailStreak == 0 {
			succeeding++
		}
	}
	return succeeding*2 > len(list)
}

// controlsHealthy implements SPEC §6.3's "controls healthy" definition:
// ≥2 of {icmp family, tcp family, https family} have a majority of targets
// succeeding.
func controlsHealthy(v view, cfg config.Incidents) bool {
	n := 0
	if majoritySucceeding(v.ICMP, cfg) {
		n++
	}
	if majoritySucceeding(v.TCP, cfg) {
		n++
	}
	if majoritySucceeding(v.HTTPS, cfg) {
		n++
	}
	return n >= 2
}

// exactlyOneNonGatewayFailing reports the single hard-failing target across
// icmp/tcp/https/dns (any group), if and only if exactly one such target
// exists.
func exactlyOneNonGatewayFailing(v view, cfg config.Incidents) (targetView, bool) {
	var found targetView
	count := 0
	for _, tv := range combined(v.ICMP, v.TCP, v.HTTPS, v.DNSPublic, v.DNSLocal) {
		if hardFailing(tv, cfg) {
			count++
			found = tv
		}
	}
	return found, count == 1
}

// anySingleTargetBelowHard reports whether any non-gateway target is
// currently failing but hasn't reached the hard-failing threshold yet.
func anySingleTargetBelowHard(v view, cfg config.Incidents) bool {
	for _, tv := range combined(v.ICMP, v.TCP, v.HTTPS, v.DNSPublic, v.DNSLocal) {
		if tv.FailStreak > 0 && tv.FailStreak < cfg.OpenAfterEvals {
			return true
		}
	}
	return false
}

func combined(lists ...[]targetView) []targetView {
	var out []targetView
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

func medianRTTMs(list []targetView) (float64, bool) {
	var vals []float64
	for _, tv := range list {
		if tv.HasRTT {
			vals = append(vals, tv.RTTMs)
		}
	}
	if len(vals) == 0 {
		return 0, false
	}
	sort.Float64s(vals)
	n := len(vals)
	if n%2 == 1 {
		return vals[n/2], true
	}
	return (vals[n/2-1] + vals[n/2]) / 2, true
}

func anyLossRatioGT(list []targetView, threshold float64) bool {
	for _, tv := range list {
		if tv.LossRatio > threshold {
			return true
		}
	}
	return false
}

// anyLossRatioGENotHard is anyLossRatioGE restricted to targets that are not
// already hard-failing (see the rule-6 comment in classify for why).
func anyLossRatioGENotHard(list []targetView, threshold float64, cfg config.Incidents) bool {
	for _, tv := range list {
		if hardFailing(tv, cfg) {
			continue
		}
		if tv.LossRatio >= threshold {
			return true
		}
	}
	return false
}

func countLossRatioGE(list []targetView, threshold float64) int {
	n := 0
	for _, tv := range list {
		if tv.LossRatio >= threshold {
			n++
		}
	}
	return n
}

// buildEvidence assembles the incident.Evidence for a verdict: the given
// reason codes plus a compact probe list (SPEC §6.1: "include ALL
// currently-failing targets + gateway + one summary per family at
// minimum").
func buildEvidence(v view, reasonCodes []string) incident.Evidence {
	seen := map[string]bool{}
	var probes []incident.ProbeSummary
	add := func(tv targetView) {
		if tv.Target == "" {
			return
		}
		key := tv.Family + "/" + tv.Target
		if seen[key] {
			return
		}
		seen[key] = true
		probes = append(probes, incident.ProbeSummary{
			Family:       tv.Family,
			Target:       tv.Target,
			FailStreak:   tv.FailStreak,
			LossRatio:    tv.LossRatio,
			LastErrClass: tv.LastErrClass,
			LastRTTMs:    tv.RTTMs,
		})
	}

	add(v.Gateway)
	families := [][]targetView{v.ICMP, v.TCP, v.HTTPS, v.DNSPublic, v.DNSLocal}
	for _, list := range families {
		for _, tv := range list {
			if tv.FailStreak > 0 {
				add(tv)
			}
		}
	}
	for _, list := range families {
		if len(list) > 0 {
			add(list[0]) // at least one representative per family, even if healthy
		}
	}

	sort.Slice(probes, func(i, k int) bool {
		if probes[i].Family != probes[k].Family {
			return probes[i].Family < probes[k].Family
		}
		return probes[i].Target < probes[k].Target
	})

	return incident.Evidence{
		ReasonCodes:       reasonCodes,
		Probes:            probes,
		LinkUp:            v.LinkUp,
		HasRoute:          v.HasRoute,
		GatewayResponsive: v.GatewayResponsive,
		ThroughputMbps:    v.ThroughputMbps,
	}
}
