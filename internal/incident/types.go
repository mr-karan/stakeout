// Package incident holds the shared incident/status types used by the
// engine, journal, diag, server, and metrics packages. Types only — no
// classification or state-machine logic lives here (see SPEC.md §6.1).
package incident

import "time"

// State is the coarse health state of the whole system.
type State string

const (
	StateHealthy  State = "healthy"
	StateDegraded State = "degraded"
	StateIncident State = "incident"
)

// Classification is a hypothesis about the root cause of a degradation —
// never asserted as fact.
type Classification string

const (
	ClassificationLocalNetwork        Classification = "local_network"
	ClassificationWANOutage           Classification = "wan_outage"
	ClassificationDNSOutage           Classification = "dns_outage"
	ClassificationUpstreamFailure     Classification = "upstream_failure"
	ClassificationCongestionSuspected Classification = "congestion_suspected"
	ClassificationUnknown             Classification = "unknown"
)

// Classifications returns all six classifications in stable order, for
// metric pre-initialization.
func Classifications() []Classification {
	return []Classification{
		ClassificationLocalNetwork,
		ClassificationWANOutage,
		ClassificationDNSOutage,
		ClassificationUpstreamFailure,
		ClassificationCongestionSuspected,
		ClassificationUnknown,
	}
}

// Confidence qualifies how strongly evidence supports a Classification.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// Reason codes — a FIXED enum referenced by Evidence.ReasonCodes.
const (
	ReasonLinkCarrierDown        = "link_carrier_down"
	ReasonDefaultRouteMissing    = "default_route_missing"
	ReasonGatewayFailing         = "gateway_failing"
	ReasonGatewayHealthy         = "gateway_healthy"
	ReasonGatewayNeverResponsive = "gateway_never_responsive"
	ReasonWANICMPFailing         = "wan_icmp_failing"
	ReasonWANICMPHealthy         = "wan_icmp_healthy"
	ReasonWANTCPFailing          = "wan_tcp_failing"
	ReasonWANTCPHealthy          = "wan_tcp_healthy"
	ReasonHTTPSFailing           = "https_failing"
	ReasonHTTPSHealthy           = "https_healthy"
	ReasonDNSPublicFailing       = "dns_public_failing"
	ReasonDNSLocalFailing        = "dns_local_failing"
	ReasonDNSHealthy             = "dns_healthy"
	ReasonSingleTargetFailing    = "single_target_failing"
	ReasonControlsHealthy        = "controls_healthy"
	ReasonElevatedRTT            = "elevated_rtt"
	ReasonElevatedLoss           = "elevated_loss"
	ReasonHighThroughput         = "high_throughput"
	ReasonInsufficientEvidence   = "insufficient_evidence"
)

// ProbeSummary is a per-target rolling summary, used both in Evidence and in
// the status API.
type ProbeSummary struct {
	Family       string  `json:"family"`
	Target       string  `json:"target"`
	FailStreak   int     `json:"fail_streak"`
	LossRatio    float64 `json:"loss_ratio"`
	LastErrClass string  `json:"last_err_class,omitempty"`
	LastRTTMs    float64 `json:"last_rtt_ms,omitempty"`
}

// Evidence is the evidence backing a Classification at a point in time.
type Evidence struct {
	ReasonCodes       []string       `json:"reason_codes"`
	Probes            []ProbeSummary `json:"probes"`
	LinkUp            bool           `json:"link_up"`
	HasRoute          bool           `json:"has_route"`
	GatewayResponsive bool           `json:"gateway_responsive"`
	ThroughputMbps    float64        `json:"throughput_mbps,omitempty"`
	Note              string         `json:"note,omitempty"`
}

// Incident is one journaled incident, from open to close.
type Incident struct {
	ID             string         `json:"id"`
	OpenedAt       time.Time      `json:"opened_at"`
	ClosedAt       *time.Time     `json:"closed_at,omitempty"`
	Classification Classification `json:"classification"`
	Confidence     Confidence     `json:"confidence"`
	Evidence       Evidence       `json:"evidence"`
	DiagCaptures   int            `json:"diag_captures"`
	ResumedRestart bool           `json:"resumed_restart,omitempty"`
}

// EventKind identifies the kind of a journaled Event.
type EventKind string

const (
	EventOpened              EventKind = "opened"
	EventReclassified        EventKind = "reclassified"
	EventDiagnosticsCaptured EventKind = "diagnostics_captured"
	EventRecovering          EventKind = "recovering"
	EventRecoveryAborted     EventKind = "recovery_aborted"
	EventResumedAfterRestart EventKind = "resumed_after_restart"
	EventClosed              EventKind = "closed"
)

// Event is one line of an incident's JSONL journal.
type Event struct {
	Time           time.Time      `json:"ts"`
	IncidentID     string         `json:"incident_id"`
	Kind           EventKind      `json:"event"`
	State          State          `json:"state"`
	Classification Classification `json:"classification"`
	Confidence     Confidence     `json:"confidence"`
	Evidence       *Evidence      `json:"evidence,omitempty"`
	DiagFiles      []string       `json:"diag_files,omitempty"`
}

// StatusSnapshot is served by GET /api/v1/status.
type StatusSnapshot struct {
	State          State          `json:"state"`
	Since          time.Time      `json:"since"`
	Classification Classification `json:"classification,omitempty"`
	Confidence     Confidence     `json:"confidence,omitempty"`
	Active         *Incident      `json:"active_incident,omitempty"`
	Families       []ProbeSummary `json:"families"`
	Recent         []Incident     `json:"recent_incidents"`
}
