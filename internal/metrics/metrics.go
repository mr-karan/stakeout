// Package metrics owns every Prometheus collector stakeout registers
// directly (probe results, incident state, diagnostics failures) plus the
// registry other packages (netstate's PromCollector) attach to via
// MustRegister. See SPEC.md §9 for the full metric inventory and the
// cardinality invariants this package must uphold.
package metrics

import (
	"log/slog"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/mr-karan/stakeout/internal/incident"
	"github.com/mr-karan/stakeout/internal/probe"
)

// histogramBuckets is shared by every RTT/duration histogram (SPEC §9).
var histogramBuckets = []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

// httpsPhases are the only values the "phase" label may take.
var httpsPhases = []string{"dns", "connect", "tls", "ttfb", "total"}

// knownFamilies bounds the "family" label: RecordResult drops (logs, never
// panics) any Result whose Family isn't one of these.
var knownFamilies = map[probe.Family]bool{
	probe.FamilyGateway: true,
	probe.FamilyICMP:    true,
	probe.FamilyTCP:     true,
	probe.FamilyDNS:     true,
	probe.FamilyHTTPS:   true,
}

// Metrics owns all stakeout Prometheus collectors on a fresh registry.
type Metrics struct {
	reg *prometheus.Registry

	probeSuccess  *prometheus.GaugeVec
	probeDuration *prometheus.HistogramVec
	probeErrors   *prometheus.CounterVec
	icmpRTT       *prometheus.HistogramVec
	icmpJitter    *prometheus.GaugeVec
	packetLoss    *prometheus.GaugeVec
	dnsRcode      *prometheus.CounterVec
	httpsPhase    *prometheus.GaugeVec

	state          *prometheus.GaugeVec
	incidentActive *prometheus.GaugeVec
	incidentsTotal *prometheus.CounterVec
	diagFailures   *prometheus.CounterVec

	lastResultAt atomic.Int64 // UnixNano of the last RecordResult call, for Healthy()
}

// New registers every stakeout-owned collector on a fresh prometheus.Registry
// and returns the handle used to record results and drive engine/diag hooks.
func New(version, commit string) *Metrics {
	reg := prometheus.NewRegistry()

	buildInfo := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "stakeout_build_info",
		Help: "Build information, always 1.",
	}, []string{"version", "commit", "goversion"})
	buildInfo.WithLabelValues(version, commit, runtime.Version()).Set(1)

	m := &Metrics{
		reg: reg,
		probeSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "stakeout_probe_success",
			Help: "1 if the last probe succeeded, else 0.",
		}, []string{"family", "target"}),
		probeDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "stakeout_probe_duration_seconds",
			Help:    "Total probe duration.",
			Buckets: histogramBuckets,
		}, []string{"family", "target"}),
		probeErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stakeout_probe_errors_total",
			Help: "Count of failed probes by error class.",
		}, []string{"family", "target", "class"}),
		icmpRTT: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "stakeout_icmp_rtt_seconds",
			Help:    "ICMP echo round-trip time, including gateway probes.",
			Buckets: histogramBuckets,
		}, []string{"target"}),
		icmpJitter: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "stakeout_icmp_rtt_jitter_seconds",
			Help: "Mean absolute successive RTT difference over the engine's window.",
		}, []string{"target"}),
		packetLoss: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "stakeout_packet_loss_ratio",
			Help: "Loss ratio over the engine's rolling window.",
		}, []string{"target"}),
		dnsRcode: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stakeout_dns_rcode_total",
			Help: "Count of DNS responses by rcode.",
		}, []string{"resolver", "rcode"}),
		httpsPhase: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "stakeout_https_phase_duration_seconds",
			Help: "Duration of each HTTPS request phase for the last probe.",
		}, []string{"target", "phase"}),
		state: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "stakeout_state",
			Help: "1 for the current state, 0 for the others; exactly one is 1.",
		}, []string{"state"}),
		incidentActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "stakeout_incident_active",
			Help: "1 if an incident of this classification is currently active.",
		}, []string{"classification"}),
		incidentsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stakeout_incidents_total",
			Help: "Count of incidents opened, by classification.",
		}, []string{"classification"}),
		diagFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stakeout_diagnostic_failures_total",
			Help: "Count of diagnostic/netstate collection failures, by kind.",
		}, []string{"kind"}),
	}

	reg.MustRegister(
		buildInfo,
		m.probeSuccess, m.probeDuration, m.probeErrors,
		m.icmpRTT, m.icmpJitter, m.packetLoss,
		m.dnsRcode, m.httpsPhase,
		m.state, m.incidentActive, m.incidentsTotal, m.diagFailures,
	)

	// Pre-initialize the classification- and state-labelled series so their
	// full cardinality is visible from the first /metrics scrape.
	for _, st := range []incident.State{incident.StateHealthy, incident.StateDegraded, incident.StateIncident} {
		m.state.WithLabelValues(string(st)).Set(0)
	}
	m.state.WithLabelValues(string(incident.StateHealthy)).Set(1) // healthy until the engine says otherwise

	for _, c := range incident.Classifications() {
		m.incidentActive.WithLabelValues(string(c)).Set(0)
		m.incidentsTotal.WithLabelValues(string(c)).Add(0)
	}

	return m
}

// Registry returns the registry every stakeout collector lives on.
func (m *Metrics) Registry() *prometheus.Registry {
	return m.reg
}

// MustRegister registers an additional collector (netstate's PromCollector)
// on the same registry.
func (m *Metrics) MustRegister(c prometheus.Collector) {
	m.reg.MustRegister(c)
}

// RecordResult is the probe sink helper: it records success/duration/errors,
// family-specific fields (RTT, rcode, HTTPS phases), and a liveness
// timestamp for Healthy(). Rolling loss/jitter windows are NOT computed
// here — the engine owns them and calls SetLossRatio/SetJitter itself.
func (m *Metrics) RecordResult(r probe.Result) {
	m.lastResultAt.Store(time.Now().UnixNano())

	if !knownFamilies[r.Family] {
		slog.Debug("metrics: dropping result for unknown family", "family", string(r.Family), "target", r.Target)
		return
	}
	family := string(r.Family)

	successVal := 0.0
	if r.Success {
		successVal = 1
	}
	m.probeSuccess.WithLabelValues(family, r.Target).Set(successVal)
	m.probeDuration.WithLabelValues(family, r.Target).Observe(r.Duration.Seconds())
	if !r.Success && r.ErrClass != probe.ErrNone {
		m.probeErrors.WithLabelValues(family, r.Target, r.ErrClass).Inc()
	}

	if r.Family == probe.FamilyICMP || r.Family == probe.FamilyGateway {
		if v, ok := r.Fields["rtt_seconds"]; ok {
			m.icmpRTT.WithLabelValues(r.Target).Observe(v)
		}
	}

	if r.Family == probe.FamilyDNS {
		if rcode, ok := r.Meta["rcode"]; ok {
			m.dnsRcode.WithLabelValues(r.Target, rcode).Inc()
		}
	}

	if r.Family == probe.FamilyHTTPS {
		for _, phase := range httpsPhases {
			if v, ok := r.Fields[phase+"_seconds"]; ok {
				m.httpsPhase.WithLabelValues(r.Target, phase).Set(v)
			}
		}
	}
}

// SetState sets stakeout_state so exactly one state label reads 1.
func (m *Metrics) SetState(s incident.State) {
	for _, st := range []incident.State{incident.StateHealthy, incident.StateDegraded, incident.StateIncident} {
		v := 0.0
		if st == s {
			v = 1
		}
		m.state.WithLabelValues(string(st)).Set(v)
	}
}

// SetIncidentActive sets whether an incident of classification c is active.
func (m *Metrics) SetIncidentActive(c incident.Classification, active bool) {
	v := 0.0
	if active {
		v = 1
	}
	m.incidentActive.WithLabelValues(string(c)).Set(v)
}

// IncIncident counts one opened incident of classification c.
func (m *Metrics) IncIncident(c incident.Classification) {
	m.incidentsTotal.WithLabelValues(string(c)).Inc()
}

// SetLossRatio publishes the engine's rolling-window loss ratio for target.
func (m *Metrics) SetLossRatio(target string, ratio float64) {
	m.packetLoss.WithLabelValues(target).Set(ratio)
}

// SetJitter publishes the engine's rolling-window RTT jitter for target.
func (m *Metrics) SetJitter(target string, seconds float64) {
	m.icmpJitter.WithLabelValues(target).Set(seconds)
}

// IncDiagFailure counts one diagnostics/netstate collection failure by kind.
func (m *Metrics) IncDiagFailure(kind string) {
	m.diagFailures.WithLabelValues(kind).Inc()
}

// Healthy reports whether RecordResult has been called within staleAfter.
func (m *Metrics) Healthy(staleAfter time.Duration) bool {
	last := m.lastResultAt.Load()
	if last == 0 {
		return false
	}
	return time.Since(time.Unix(0, last)) <= staleAfter
}
