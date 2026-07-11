# stakeout — Implementation Specification (v1)

> stakeout was extracted from a homelab project where it was called netwatch.

This document is the **binding implementation contract** for the `stakeout`
agent. Implementers: follow the signatures, names, and rules here exactly.
Where this spec pins a signature, do not "improve" it — cross-package wiring
is written against these signatures by other implementers in parallel.

## 1. Product summary

`stakeout` is a single Go binary intended to run on a home network gateway
machine (host network, `NET_RAW` only) that continuously probes the local
network, WAN, DNS, and HTTPS paths; classifies degradations into
evidence-backed incident hypotheses; persists a durable incident journal
with bounded on-incident diagnostics; and exposes Prometheus metrics + a
read-only status API on `127.0.0.1` for an external scraper (e.g.
Prometheus, a VictoriaMetrics agent) to pull from.

Non-goals (v1): remote-write, Grafana dashboards, Telegram, Gatus config,
router/AP/client telemetry, IPv6 ICMP, speed tests.

Guiding principles:

- **Classifications are hypotheses, not facts.** Every classification carries
  reason codes, evidence, and a confidence level. Never assert "ISP fault".
- **Low metric cardinality.** Labels come only from validated config `name`
  fields and small fixed enums. Rich evidence goes in the journal/status API.
- **Probing never blocks.** Diagnostics, journal writes, and slow targets
  must never delay probe cycles or state transitions.
- **Fail closed on config, fail open at runtime.** Bad config = refuse to
  start with an actionable error. Runtime collection failures = log, count,
  continue.

## 2. Repository layout

Everything lives at the repository root:

```
docs/DESIGN.md               this document (originally SPEC.md)
README.md                   operator doc (capability, mounts, endpoints, deploy)
docker-compose.yml          host-network stack definition
Dockerfile                  multi-stage build (golang:1.26-alpine → alpine:3.22)
.dockerignore               excludes *.md, .git, config*.yaml
config.example.yaml         safe-by-default sample config (no secrets)
go.mod / go.sum             module github.com/mr-karan/stakeout, go 1.26
cmd/stakeout/main.go        flag parsing, wiring, signal handling, healthcheck mode
internal/config/            config types, loading, validation
internal/probe/             probe core types, scheduler, and all probe families
internal/netstate/          default route / interface / counters collector + prom collector
internal/incident/          shared incident + status types (no logic)
internal/engine/            evaluation windows, state machine, classifier
internal/journal/           JSONL journal, atomic active-incident state, retention
internal/diag/              allowlisted diagnostics runner + snapshot assembly
internal/metrics/           all Prometheus collectors and recording helpers
internal/server/            HTTP server: /metrics, /healthz, /api/v1/status
```

Dependencies (the **only** allowed third-party modules; added once in the
foundation step — later steps must not touch `go.mod`):

- `github.com/prometheus/client_golang`
- `github.com/miekg/dns`
- `golang.org/x/net` (icmp, ipv4)
- `gopkg.in/yaml.v3`

Standard library everywhere else. Logging: `log/slog`, JSON handler, stdout.

## 3. Configuration

File: YAML, mounted read-only at `/etc/stakeout/config.yaml`. Loaded once at
startup; no hot reload in v1.

### 3.1 Schema (Go types in `internal/config`)

```go
package config

type Config struct {
    ListenAddr       string       `yaml:"listen_addr"`        // default "127.0.0.1:9099"
    AllowNonLoopback bool         `yaml:"allow_non_loopback"` // default false
    DataDir          string       `yaml:"data_dir"`           // default "/data"
    LogLevel         string       `yaml:"log_level"`          // debug|info|warn|error, default info
    Probes           Probes       `yaml:"probes"`
    WAN              WAN          `yaml:"wan"`
    Incidents        Incidents    `yaml:"incidents"`
    Diagnostics      Diagnostics  `yaml:"diagnostics"`
    Retention        Retention    `yaml:"retention"`
}

type Probes struct {
    Gateway GatewayProbe  `yaml:"gateway"`
    ICMP    []ICMPTarget  `yaml:"icmp"`
    TCP     []TCPTarget   `yaml:"tcp"`
    DNS     DNSProbe      `yaml:"dns"`
    HTTPS   []HTTPSTarget `yaml:"https"`
}

type GatewayProbe struct {
    Enabled  bool          `yaml:"enabled"`  // default true
    Interval time.Duration `yaml:"interval"` // default 5s
    Timeout  time.Duration `yaml:"timeout"`  // default 2s
}

type ICMPTarget struct {
    Name     string        `yaml:"name"`
    Address  string        `yaml:"address"`  // IPv4 literal only
    Interval time.Duration `yaml:"interval"` // default 5s
    Timeout  time.Duration `yaml:"timeout"`  // default 2s
}

type TCPTarget struct {
    Name     string        `yaml:"name"`
    Address  string        `yaml:"address"`  // host:port, port default judgement: must be explicit
    Interval time.Duration `yaml:"interval"` // default 15s
    Timeout  time.Duration `yaml:"timeout"`  // default 5s
}

type DNSProbe struct {
    QueryName  string        `yaml:"query_name"`  // default "example.com."
    QueryTypes []string      `yaml:"query_types"` // subset of {A, AAAA}, default [A]
    Interval   time.Duration `yaml:"interval"`    // default 10s
    Timeout    time.Duration `yaml:"timeout"`     // default 3s
    Resolvers  []DNSResolver `yaml:"resolvers"`
}

type DNSResolver struct {
    Name    string `yaml:"name"`
    Address string `yaml:"address"` // host:port, port required (":53")
    Group   string `yaml:"group"`   // "local" | "public"
}

type HTTPSTarget struct {
    Name         string        `yaml:"name"`
    URL          string        `yaml:"url"`           // https:// only
    ExpectStatus int           `yaml:"expect_status"` // default 204
    Interval     time.Duration `yaml:"interval"`      // default 15s
    Timeout      time.Duration `yaml:"timeout"`       // default 5s
}

type WAN struct {
    CapacityMbps float64 `yaml:"capacity_mbps"` // 0 disables congestion_suspected
    PublicIPURL  string  `yaml:"public_ip_url"` // optional; queried ONLY during diagnostics
}

type Incidents struct {
    EvaluationInterval time.Duration `yaml:"evaluation_interval"` // default 5s
    OpenAfterEvals     int           `yaml:"open_after_evals"`    // default 3
    CloseAfter         time.Duration `yaml:"close_after"`         // default 120s
    WindowSize         time.Duration `yaml:"window_size"`         // default 60s
    DegradedLossRatio  float64       `yaml:"degraded_loss_ratio"` // default 0.05
    IncidentLossRatio  float64       `yaml:"incident_loss_ratio"` // default 0.40
    ElevatedRTT        time.Duration `yaml:"elevated_rtt"`        // default 150ms
    CongestionUtil     float64       `yaml:"congestion_util"`     // default 0.70 of capacity
}

type Diagnostics struct {
    Enabled        bool          `yaml:"enabled"`          // default true
    MTRTarget      string        `yaml:"mtr_target"`       // IPv4 literal, default "1.1.1.1"
    MaxPerIncident int           `yaml:"max_per_incident"` // default 3
    Timeout        time.Duration `yaml:"timeout"`          // default 60s
    MaxOutputKB    int           `yaml:"max_output_kb"`    // default 256
}

type Retention struct {
    MaxAgeDays int `yaml:"max_age_days"` // default 180
    MaxTotalMB int `yaml:"max_total_mb"` // default 512
}

// Load reads, defaults, and validates. All validation errors are joined and
// reported together (errors.Join), each prefixed with its YAML path, e.g.
// `probes.icmp[1].address: not an IPv4 literal`.
func Load(path string) (*Config, error)
```

### 3.2 Validation rules (eager, all-at-once)

- `name` fields: `^[a-z0-9][a-z0-9-]{0,31}$`, unique **within their probe
  family** and unique across ICMP+TCP+HTTPS combined (they share the `target`
  label space with distinct `family`, but keep them globally unique anyway to
  simplify dashboards).
- ICMP: **at least 2 targets** (independence requirement); addresses must be
  IPv4 literals; no duplicates.
- TCP: address must be `host:port` with numeric port 1–65535.
- DNS: at least 1 resolver; at least 1 resolver with `group: public` ;
  `group` ∈ {local, public}; `query_name` a valid FQDN (normalize to trailing
  dot); `query_types` ⊆ {A, AAAA}, non-empty.
- HTTPS: at least 2 targets; URL must parse, scheme `https`, no userinfo;
  `expect_status` in 100–599.
- All intervals in `[1s, 10m]`; every `timeout` > 0 and < its `interval`.
- `incidents`: `open_after_evals` ≥ 1; `close_after` ≥ `evaluation_interval`;
  ratios in (0,1]; `degraded_loss_ratio` < `incident_loss_ratio`;
  `window_size` ≥ 2× the largest probe interval.
- `wan.public_ip_url`: empty or https URL.
- `diagnostics.mtr_target`: IPv4 literal. `max_per_incident` 0–10.
- `retention`: `max_age_days` ≥ 1, `max_total_mb` ≥ 16.
- `listen_addr` must resolve to a loopback IP; **refuse** non-loopback binds
  (defense for host networking).
- `data_dir` non-empty absolute path.

Unknown YAML keys are an error (`yaml.Decoder.KnownFields(true)`).

## 4. Probe core (`internal/probe`)

```go
package probe

type Family string

const (
    FamilyGateway Family = "gateway"
    FamilyICMP    Family = "icmp"
    FamilyTCP     Family = "tcp"
    FamilyDNS     Family = "dns"
    FamilyHTTPS   Family = "https"
)

// ErrClass values — a FIXED enum; never free-form error text.
const (
    ErrNone        = ""
    ErrTimeout     = "timeout"
    ErrRefused     = "refused"
    ErrUnreachable = "unreachable"
    ErrDNS         = "dns_error"
    ErrTLS         = "tls_error"
    ErrBadStatus   = "bad_status"
    ErrNoRoute     = "no_route"
    ErrRcode       = "bad_rcode"
    ErrOther       = "other"
)

type Result struct {
    Family   Family
    Target   string            // config name (or "gateway")
    Time     time.Time
    Duration time.Duration     // total probe duration
    Success  bool
    ErrClass string            // one of the constants above
    Fields   map[string]float64 // numeric details, keys fixed per family (§4.x)
    Meta     map[string]string  // bounded strings, keys fixed per family
}

type Prober interface {
    Family() Family
    Target() string
    Interval() time.Duration
    // Probe must respect ctx and return within ctx deadline + small grace.
    Probe(ctx context.Context) Result
}

// Scheduler runs one goroutine per prober with jittered start (target-hash
// based, < interval) so cycles don't stampede. Each tick gets
// context.WithTimeout(parent, prober timeout). If a probe overruns into the
// next tick, that tick is skipped (time.Ticker semantics). sink must be
// fast/non-blocking; it is called from probe goroutines.
func NewScheduler(probers []Prober, sink func(Result), logger *slog.Logger) *Scheduler
func (s *Scheduler) Run(ctx context.Context) // blocks; returns after all goroutines exit
```

Result invariants (enforced by tests): `Fields`/`Meta` keys are from the
fixed per-family sets below; `Target` is always a validated config name.

### 4.1 ICMP prober (`icmp.go`)

```go
func NewICMP(name, address string, interval, timeout time.Duration) (*ICMP, error)
```

- Raw IPv4 sockets via `golang.org/x/net/icmp` (`icmp.ListenPacket("ip4:icmp", "")`),
  one conn per prober held open across cycles; echo ID = `(os.Getpid() ^ salt) & 0xffff`
  with a per-prober salt, seq increments per cycle. Ignore non-matching
  replies (other probers share the host namespace). Do NOT shell out to ping.
- One echo per cycle. Loss ratio is computed over the rolling window by the
  metrics/engine layer, not by sending bursts.
- `Fields`: `rtt_seconds` (on success).
- Error mapping: deadline → `timeout`; ICMP dest-unreachable reply →
  `unreachable`; socket errors → `other`.

### 4.2 Gateway prober (`gateway.go`)

```go
type RouteSource interface { // implemented by *netstate.Collector
    DefaultRoute() (gw netip.Addr, iface string, ok bool)
}
func NewGateway(rs RouteSource, cfg config.GatewayProbe) (*Gateway, error)
```

- Each cycle asks `RouteSource` for the current gateway; if no default route,
  return `Success: false, ErrClass: ErrNoRoute` (do not error the prober).
- Otherwise ICMP-echo the gateway (same mechanics as §4.1, own socket).
- `Target()` returns `"gateway"`. `Meta`: none (gateway IP is NOT a label;
  it is exposed via `stakeout_default_route_info`).
- Routers that never answer ICMP are handled by the **engine** (§6.3
  responsiveness gate), not here.

### 4.3 TCP prober (`tcp.go`)

```go
func NewTCP(name, address string, interval, timeout time.Duration) (*TCP, error)
```

- `net.Dialer.DialContext("tcp4", address)`; success = connect completes;
  close immediately (no data). `Fields`: `connect_seconds`.
- Error mapping: `ECONNREFUSED` → `refused`; deadline → `timeout`;
  `EHOSTUNREACH`/`ENETUNREACH` → `unreachable`; DNS failure (if address is a
  hostname) → `dns_error`; else `other`.

### 4.4 DNS prober (`dns.go`)

```go
func NewDNS(r config.DNSResolver, queryName string, queryTypes []string,
    interval, timeout time.Duration) (*DNS, error)
```

- `github.com/miekg/dns`. For each configured qtype in one cycle: UDP query
  with `RecursionDesired`; on truncation (TC bit) retry over TCP.
- Success = **every** qtype returned rcode NOERROR. Duration = sum of query
  durations. First failure sets ErrClass (`timeout`, `bad_rcode`, `other`).
- `Fields`: `duration_seconds`. `Meta`: `rcode` (worst rcode seen, from the
  fixed set `NOERROR|NXDOMAIN|SERVFAIL|REFUSED|TIMEOUT|OTHER`), `group`
  (resolver group from config).
- `Target()` = resolver name.

### 4.5 HTTPS prober (`https.go`)

```go
func NewHTTPS(t config.HTTPSTarget) (*HTTPS, error)
```

- Fresh `http.Transport` per cycle (`DisableKeepAlives: true`) so every probe
  measures a full DNS+TCP+TLS handshake; `net/http/httptrace` captures phases.
- `CheckRedirect` returns `http.ErrUseLastResponse` (no redirect following).
  Request: `GET`, `User-Agent: stakeout/<version>`. Read and discard at most
  1 KiB of body; always close.
- TLS verification ON (default transport behavior). **No** insecure flags.
- Success = status == `expect_status`. Otherwise `bad_status` (got a
  response) or mapped transport error (`dns_error`, `tls_error`, `timeout`,
  `refused`, `unreachable`, `other`).
- `Fields`: `dns_seconds`, `connect_seconds`, `tls_seconds`, `ttfb_seconds`,
  `total_seconds` (phases 0 when not reached). `Meta`: `status` ("204",
  "000" when no response).

## 5. Net state (`internal/netstate`)

```go
package netstate

type Snapshot struct {
    Time         time.Time
    HasRoute     bool
    Gateway      netip.Addr
    Interface    string
    CarrierUp    bool
    RxBytes, TxBytes     uint64
    RxErrors, TxErrors   uint64
    RxDropped, TxDropped uint64
}

// Collector polls every interval (5s): default route from /proc/net/route
// (flags RTF_UP|RTF_GATEWAY, destination 0.0.0.0), carrier from
// /sys/class/net/<iface>/carrier, counters from
// /sys/class/net/<iface>/statistics/{rx_bytes,tx_bytes,rx_errors,tx_errors,rx_dropped,tx_dropped}.
// Root paths are constructor params so tests use a fake filesystem dir.
func NewCollector(procRoot, sysRoot string, interval time.Duration, logger *slog.Logger) *Collector
func (c *Collector) Run(ctx context.Context)
func (c *Collector) Snapshot() Snapshot                          // latest, thread-safe
func (c *Collector) DefaultRoute() (netip.Addr, string, bool)    // satisfies probe.RouteSource

// PromCollector implements prometheus.Collector over the live Collector:
//   stakeout_link_up{interface}
//   stakeout_default_route_present
//   stakeout_default_route_info{interface,gateway} == 1 (absent when no route)
//   stakeout_interface_receive_bytes_total{interface}   (CounterValue from kernel)
//   stakeout_interface_transmit_bytes_total{interface}
//   stakeout_interface_receive_errors_total{interface}
//   stakeout_interface_transmit_errors_total{interface}
//   stakeout_interface_receive_dropped_total{interface}
//   stakeout_interface_transmit_dropped_total{interface}
func NewPromCollector(c *Collector) prometheus.Collector
```

Only the current default-route interface is reported (one `interface` label
value at a time; it may change if the route moves — that is acceptable, still
bounded). If the default route disappears, keep reporting counters for the
last-known interface and set `stakeout_default_route_present` to 0.

Parse failures: log at warn, keep previous snapshot, increment
`stakeout_diagnostic_failures_total{kind="netstate"}` via a callback
`SetFailureHook(func(kind string))` — wired to metrics in main.

## 6. Incident model

### 6.1 Shared types (`internal/incident` — types only, no logic)

```go
package incident

type State string        // "healthy" | "degraded" | "incident"
type Classification string // "local_network" | "wan_outage" | "dns_outage" |
                           // "upstream_failure" | "congestion_suspected" | "unknown"
type Confidence string   // "low" | "medium" | "high"

// Classifications() returns all six in stable order (for metric pre-init).
func Classifications() []Classification

type ProbeSummary struct {
    Family      string  `json:"family"`
    Target      string  `json:"target"`
    FailStreak  int     `json:"fail_streak"`
    LossRatio   float64 `json:"loss_ratio"`   // over window
    LastErrClass string `json:"last_err_class,omitempty"`
    LastRTTMs   float64 `json:"last_rtt_ms,omitempty"`
}

type Evidence struct {
    ReasonCodes []string       `json:"reason_codes"`
    Probes      []ProbeSummary `json:"probes"`
    LinkUp      bool           `json:"link_up"`
    HasRoute    bool           `json:"has_route"`
    GatewayResponsive bool     `json:"gateway_responsive"` // recent-history gate, §6.3
    ThroughputMbps  float64    `json:"throughput_mbps,omitempty"`
    Note        string         `json:"note,omitempty"`
}

type Incident struct {
    ID             string         `json:"id"` // "inc-20260710-181503-3f2a"
    OpenedAt       time.Time      `json:"opened_at"`
    ClosedAt       *time.Time     `json:"closed_at,omitempty"`
    Classification Classification `json:"classification"`
    Confidence     Confidence     `json:"confidence"`
    Evidence       Evidence       `json:"evidence"`         // evidence at open (or latest reclassification)
    DiagCaptures   int            `json:"diag_captures"`
    ResumedRestart bool           `json:"resumed_restart,omitempty"`
}

type EventKind string // "opened" | "reclassified" | "diagnostics_captured" |
                      // "recovering" | "recovery_aborted" | "resumed_after_restart" | "closed"

type Event struct {
    Time       time.Time      `json:"ts"`
    IncidentID string         `json:"incident_id"`
    Kind       EventKind      `json:"event"`
    State      State          `json:"state"`
    Classification Classification `json:"classification"`
    Confidence Confidence     `json:"confidence"`
    Evidence   *Evidence      `json:"evidence,omitempty"`
    DiagFiles  []string       `json:"diag_files,omitempty"` // relative paths
}

type StatusSnapshot struct { // served by /api/v1/status
    State          State           `json:"state"`
    Since          time.Time       `json:"since"`
    Classification Classification  `json:"classification,omitempty"` // when degraded/incident
    Confidence     Confidence      `json:"confidence,omitempty"`
    Active         *Incident       `json:"active_incident,omitempty"`
    Families       []ProbeSummary  `json:"families"`
    Recent         []Incident      `json:"recent_incidents"` // last ≤ 20, newest first
}
```

Reason codes — FIXED enum (string constants in `internal/incident`):
`link_carrier_down`, `default_route_missing`, `gateway_failing`,
`gateway_healthy`, `gateway_never_responsive`, `wan_icmp_failing`,
`wan_icmp_healthy`, `wan_tcp_failing`, `wan_tcp_healthy`, `https_failing`,
`https_healthy`, `dns_public_failing`, `dns_local_failing`, `dns_healthy`,
`single_target_failing`, `controls_healthy`, `elevated_rtt`,
`elevated_loss`, `high_throughput`, `insufficient_evidence`.

### 6.2 Engine (`internal/engine`)

```go
package engine

type Journal interface { // implemented by *journal.Journal
    AppendEvent(ev incident.Event) error
    SaveActive(inc *incident.Incident) error
    ClearActive() error
}

type DiagRunner interface { // implemented by *diag.Runner; must be async & non-blocking
    // Capture runs in its own goroutine internally; returns immediately.
    // done is called with the relative file names written (may be empty).
    Capture(incidentID string, seq int, ev incident.Evidence, done func(files []string))
}

type NetState interface { // implemented by *netstate.Collector
    Snapshot() netstate.Snapshot
}

type Metrics interface { // implemented by *metrics.Metrics
    SetState(s incident.State)
    SetIncidentActive(c incident.Classification, active bool)
    IncIncident(c incident.Classification)
    SetLossRatio(target string, ratio float64)
    SetJitter(target string, seconds float64)
}

func New(cfg config.Incidents, wan config.WAN, resolved *config.Config,
    j Journal, d DiagRunner, ns NetState, m Metrics,
    active *incident.Incident, // recovered from journal at boot, may be nil
    logger *slog.Logger) *Engine

func (e *Engine) HandleResult(r probe.Result)  // thread-safe sink; O(1), never blocks
func (e *Engine) Run(ctx context.Context)      // evaluation ticker; persists active incident on ctx cancel
func (e *Engine) Status() incident.StatusSnapshot
```

Internals:

- Per-target ring buffer of the last `window_size / interval` results
  (min 4 slots). Tracks fail streak, window loss ratio, last RTTs (jitter =
  mean absolute successive RTT difference over window, ICMP only).
- Every `evaluation_interval`: build a `view` (all target summaries + netstate
  snapshot + throughput Mbps from counter deltas), then run the classifier.
- **Classifier is a pure function** — the heart of testability:

```go
type verdict struct {
    Severity       incident.State // healthy | degraded | incident
    Classification incident.Classification
    Confidence     incident.Confidence
    Evidence       incident.Evidence
}
func classify(v view, cfg config.Incidents, capacityMbps float64) verdict
```

### 6.3 Classification rules (priority order — first match wins)

Definitions: a target is **hard-failing** when its fail streak ≥
`open_after_evals` probes; a family is failing when ALL its targets are
hard-failing; "controls healthy" = ≥ 2 of {icmp family, tcp family, https
family} have a majority of targets succeeding.

**Gateway responsiveness gate:** gateway ICMP evidence counts ONLY if the
gateway answered at least one echo in the last 10 minutes
(`gateway_responsive`). A gateway that has never answered since boot yields
reason `gateway_never_responsive` and is excluded from all rules. Lack of
gateway ICMP alone must NEVER produce `local_network`.

1. **local_network** (incident): carrier down, OR no default route, OR
   (`gateway_responsive` AND gateway hard-failing AND ≥ 1 other family
   failing). Confidence: high for carrier/route (direct kernel evidence);
   medium for gateway-corroborated.
2. **wan_outage** (incident): link up + route present + gateway healthy (or
   ungated) AND ≥ 2 ICMP targets hard-failing AND (https family failing OR
   tcp family failing). Confidence: high when ICMP+HTTPS+TCP all failing;
   medium when two families.
3. **dns_outage** (incident): all `public` resolvers hard-failing AND
   controls healthy (IP-literal ICMP/TCP prove the wire works). Confidence:
   high if local resolver also failing, medium otherwise. If ONLY the
   `local`-group resolver fails (e.g. a LAN or VPN-reached resolver), that
   is `upstream_failure` targeting it, never `dns_outage` — a local
   resolver's path is not independent of the local network.
4. **upstream_failure** (incident): exactly one non-gateway target (any
   family) hard-failing while controls healthy. Confidence: medium (high if
   its streak ≥ 2× `open_after_evals`).
4b/5b. **single-family outage** (evaluated after rule 5 so saturation wins
   under high throughput): exactly one of {icmp, tcp, https} entirely
   hard-failing while controls healthy and both DNS groups not all-failing →
   incident, classification `unknown`, confidence low (evidence supports
   "this family's path is broken", nothing stronger) — EXCEPT when every
   HTTPS target fails with `dns_error` while directly-probed resolvers
   answer: that implicates the SYSTEM resolver path (HTTPS probes resolve
   via the host resolver, not the probed ones) → `dns_outage`, confidence
   low, with an explanatory evidence note. Sibling case: the `local`
   resolver group (≥2 resolvers) entirely failing while everything else is
   healthy → `upstream_failure`, confidence medium (single provider/path).
5. **congestion_suspected** (degraded, never straight to incident): requires
   `capacity_mbps > 0`, throughput ≥ `congestion_util × capacity`, AND
   (median window RTT across ICMP targets > `elevated_rtt` OR any window
   loss ratio > `degraded_loss_ratio`). Confidence: low always. Reasons:
   `high_throughput` + `elevated_rtt`/`elevated_loss`. If loss also crosses
   `incident_loss_ratio` on ≥ 2 ICMP targets, escalate to incident,
   classification stays `congestion_suspected`, confidence low.
6. **degraded** (no incident): any window loss ratio ≥ `degraded_loss_ratio`
   on a WAN target, or any single target failing below hard threshold →
   Severity degraded, Classification `unknown`, Confidence low.
7. **unknown** (incident): multiple families failing in a pattern matching
   none of the above (e.g. gateway unresponsive-gated + everything failing).
   Confidence low, reasons include `insufficient_evidence`. Better an honest
   `unknown` than a confident lie.
7b. **safety net** (degraded): any non-gateway target still hard-failing
   after rules 1–7 → Severity degraded, Classification `unknown`,
   Confidence low. Never report healthy while a target is hard-down.
8. Otherwise **healthy**.

### 6.4 State machine + debounce

States: `healthy`, `degraded`, `incident` (+ internal `recovering` flag while
in `incident`).

- healthy/degraded ↔ move freely per verdict (no journal records; metrics +
  status only).
- → `incident` when verdict severity == incident for **`open_after_evals`
  consecutive evaluations** (counter resets on non-incident verdict). On
  open: mint ID `inc-<UTC yyyymmdd-hhmmss>-<4 hex crypto/rand>`, persist
  active state, append `opened` event, `IncIncident`, `SetIncidentActive`,
  trigger diagnostics.
- While open, if classification changes and persists for `open_after_evals`
  consecutive evaluations: append `reclassified` (same incident ID — a
  material change, not a new incident), update active state, trigger
  diagnostics (subject to `max_per_incident`).
- Recovery: when verdict severity < incident, set `recovering`, append
  `recovering` once. If severity < incident holds continuously for
  `close_after`, append `closed`, `ClearActive`, state ← current verdict
  severity. If an incident-severity verdict re-fires during the debounce:
  clear `recovering`, append `recovery_aborted`, SAME incident continues.
- **Restart recovery:** if `active` != nil at boot, start in state
  `incident` with that incident (same ID), append `resumed_after_restart`.
  The close debounce may not complete before `close_after` of fresh uptime
  has elapsed (ring buffers start empty; do not close on an empty window).
  Never mint a new ID while an active incident exists.
- On shutdown (ctx cancel): persist active incident via `SaveActive`; do not
  close it.

Diagnostics triggers are fire-and-forget; a hung/failed capture must not
delay any transition (enforced by the async `DiagRunner` contract).

## 7. Journal (`internal/journal`)

```go
package journal

func Open(dataDir string, ret config.Retention, logger *slog.Logger) (*Journal, error)
func (j *Journal) ActiveIncident() (*incident.Incident, error) // nil,nil when none
func (j *Journal) SaveActive(inc *incident.Incident) error     // write temp + fsync + rename
func (j *Journal) ClearActive() error
func (j *Journal) AppendEvent(ev incident.Event) error         // O_APPEND one-line JSON + fsync
func (j *Journal) RecentIncidents(n int) []incident.Incident   // newest first, from closed index + active
func (j *Journal) IncidentDir(id string) string                // dir for diag files (creates)
func (j *Journal) Prune(ctx context.Context) error             // age + total-size caps
func (j *Journal) RunRetention(ctx context.Context)            // prune at start + every 12h
```

Layout under `dataDir`:

```
state/active.json                     atomic active-incident snapshot
incidents/<id>.jsonl                  events for one incident, append-only
incidents/<id>/                       diag captures (diag-1.json, diag-1-mtr.txt, …)
incidents/closed.jsonl                one summary line per closed incident (for RecentIncidents)
```

Rules: `Open` creates dirs `0755`; corrupt `active.json` → log error, rename
to `active.json.corrupt`, return nil (never crash-loop on bad state).
`Prune` deletes `<id>.jsonl` + `<id>/` for incidents whose close time exceeds
`max_age_days`, then oldest-first until total ≤ `max_total_mb`; NEVER touches
the active incident; compacts `closed.jsonl` accordingly.

## 8. Diagnostics (`internal/diag`)

```go
package diag

type SnapshotSource interface { // *netstate.Collector satisfies Snapshot()
    Snapshot() netstate.Snapshot
}
type Dirs interface { IncidentDir(id string) string } // *journal.Journal

func NewRunner(cfg config.Diagnostics, wan config.WAN, ns SnapshotSource,
    dirs Dirs, m FailureCounter, logger *slog.Logger) *Runner
type FailureCounter interface{ IncDiagFailure(kind string) }

func (r *Runner) Capture(incidentID string, seq int, ev incident.Evidence, done func([]string)))
func (r *Runner) Close() // cancels in-flight captures and waits (bounded by process kill grace)
```

`diagnostics.enabled: false` short-circuits Capture entirely (no exec, no
public-IP fetch; done(nil) still called). Close cancels the runner's root
context so an in-flight mtr aborts within ~5s instead of pinning shutdown
past Docker's stop grace period — partial diagnostic output beats a
SIGKILLed process.

```go
```

Per capture (all inside one goroutine, whole capture wrapped in
`context.WithTimeout(cfg.Timeout)`):

1. `diag-<seq>.json`: netstate snapshot, evidence, resolver list from config,
   and — iff `wan.public_ip_url` set — the WAN IP fetched with a 5s-timeout
   GET (body capped 256 bytes, must parse as IP or is recorded as error).
2. `diag-<seq>-mtr.txt`: traceroute report.

Command allowlist — the ONLY exec surface in the binary, fixed argv, no
shell, no user-controlled strings (`mtr_target` is config-validated IPv4):

```go
{"mtr", "-n", "-r", "-w", "-c", "5", "-m", "20", target}
// fallback if mtr not in PATH:
{"traceroute", "-n", "-w", "2", "-q", "1", "-m", "20", target}
```

`exec.CommandContext`; stdout+stderr each capped at `max_output_kb` KiB via a
limiting writer (excess discarded, marked `[truncated]`); process killed at
deadline (`cmd.Cancel` default + `WaitDelay: 5s`). Rate limit: caller passes
`seq`; Runner refuses `seq > max_per_incident` (counts as skipped, not
failure). Every failure → `IncDiagFailure(kind)` with kind ∈
{`mtr`, `public_ip`, `snapshot_write`} and log at warn. Never returns errors
to the engine.

## 9. Metrics (`internal/metrics`)

```go
package metrics

func New(version, commit string) *Metrics   // registers everything on a fresh prometheus.Registry
func (m *Metrics) Registry() *prometheus.Registry
func (m *Metrics) MustRegister(c prometheus.Collector) // for netstate PromCollector
func (m *Metrics) RecordResult(r probe.Result)         // the probe sink helper
// Engine hooks: SetState, SetIncidentActive, IncIncident, SetLossRatio, SetJitter
// Diag/netstate hooks: IncDiagFailure(kind string)
func (m *Metrics) Healthy(staleAfter time.Duration) bool // last RecordResult within staleAfter
```

Full metric inventory (name / type / labels):

| Metric | Type | Labels |
|---|---|---|
| `stakeout_build_info` | gauge=1 | `version`, `commit`, `goversion` |
| `stakeout_probe_success` | gauge 0/1 | `family`, `target` |
| `stakeout_probe_duration_seconds` | histogram | `family`, `target` |
| `stakeout_probe_errors_total` | counter | `family`, `target`, `class` |
| `stakeout_icmp_rtt_seconds` | histogram | `target` (incl. `gateway`) |
| `stakeout_icmp_rtt_jitter_seconds` | gauge | `target` |
| `stakeout_packet_loss_ratio` | gauge | `target` |
| `stakeout_dns_rcode_total` | counter | `resolver`, `rcode` |
| `stakeout_https_phase_duration_seconds` | gauge | `target`, `phase` ∈ dns,connect,tls,ttfb,total |
| `stakeout_link_up` | gauge | `interface` |
| `stakeout_default_route_present` | gauge | — |
| `stakeout_default_route_info` | gauge=1 | `interface`, `gateway` |
| `stakeout_interface_receive_bytes_total` | counter | `interface` |
| `stakeout_interface_transmit_bytes_total` | counter | `interface` |
| `stakeout_interface_receive_errors_total` | counter | `interface` |
| `stakeout_interface_transmit_errors_total` | counter | `interface` |
| `stakeout_interface_receive_dropped_total` | counter | `interface` |
| `stakeout_interface_transmit_dropped_total` | counter | `interface` |
| `stakeout_state` | gauge 0/1 | `state` ∈ healthy,degraded,incident (exactly one =1) |
| `stakeout_incident_active` | gauge 0/1 | `classification` (all 6 pre-initialized to 0) |
| `stakeout_incidents_total` | counter | `classification` (all 6 pre-initialized) |
| `stakeout_diagnostic_failures_total` | counter | `kind` ∈ mtr,public_ip,snapshot_write,netstate |

(Deviation from the brief: `stakeout_dns_rcode` is shipped as
`stakeout_dns_rcode_total`, a counter with a bounded `rcode` label —
Prometheus-idiomatic and strictly more useful than a numeric-rcode gauge.)

Cardinality invariants (tested): label values for `target`/`resolver` come
only from config names + `"gateway"`; `class`/`rcode`/`phase`/`state`/
`classification`/`kind` come only from the fixed enums; NO label value ever
contains a URL, raw error text, or an IP other than the single gateway IP in
`stakeout_default_route_info`.

Histogram buckets: RTT/duration
`[.001,.0025,.005,.01,.025,.05,.1,.25,.5,1,2.5,5,10]`.

`RecordResult` also maintains per-ICMP-target rolling windows and publishes
`stakeout_packet_loss_ratio`/jitter? **No** — loss/jitter windows live in the
ENGINE (single owner of windows); engine calls `SetLossRatio`/`SetJitter`
each evaluation. `RecordResult` handles success/duration/errors/rcode/phase
gauges only, plus records a liveness timestamp for `Healthy()`.

## 10. HTTP server (`internal/server`)

```go
package server

func New(addr string, m *metrics.Metrics, status func() incident.StatusSnapshot,
    logger *slog.Logger) *Server
func (s *Server) Run(ctx context.Context) error // ListenAndServe + graceful Shutdown(5s) on ctx cancel
```

- `GET /metrics` — `promhttp.HandlerFor(m.Registry(), ...)`.
- `GET /healthz` — 200 `ok` when `m.Healthy(60s)`, else 503 `stale`.
- `GET /api/v1/status` — `application/json`, the `StatusSnapshot`;
  read-only; any other method 405. Add `Cache-Control: no-store`.
- Timeouts: `ReadHeaderTimeout: 5s`, `ReadTimeout: 10s`, `WriteTimeout: 30s`,
  `IdleTimeout: 60s`. No pprof (loopback or not — YAGNI).

## 11. `cmd/stakeout/main.go`

Flags: `-config /etc/stakeout/config.yaml`, `-healthcheck`, `-version`.

- `-healthcheck`: load config for `listen_addr`, GET
  `http://<listen_addr>/healthz` with 3s timeout, exit 0 on 200 else 1.
  (Used by the Docker healthcheck; no extra binaries needed.)
- Normal mode wiring order: config → logger (slog JSON, level from config) →
  metrics → journal.Open → journal.ActiveIncident → netstate.NewCollector
  (`/proc`, `/sys`, 5s) + register PromCollector → diag.NewRunner → engine.New
  → build probers from config (gateway prober takes the netstate collector) →
  scheduler with sink `func(r) { m.RecordResult(r); eng.HandleResult(r) }` →
  server. Run everything under one errgroup-style structure (plain
  `sync.WaitGroup` + a root `signal.NotifyContext(SIGINT, SIGTERM)`).
- Shutdown: root ctx cancel → scheduler drains, engine persists active,
  diag.Close, server graceful. Process exits 0 within ~10s.
- `version`/`commit` injected via `-ldflags "-X main.version=... -X main.commit=..."`.
- Startup log line (info): version, config path, listen addr, target counts.
  Never log secrets (there are none) and never log full diag output at info.

## 12. Deployment stack

### 12.1 `Dockerfile`

```dockerfile
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/stakeout ./cmd/stakeout

FROM alpine:3.22
RUN apk add --no-cache ca-certificates mtr
COPY --from=build /out/stakeout /usr/local/bin/stakeout
ENTRYPOINT ["/usr/local/bin/stakeout"]
CMD ["-config", "/etc/stakeout/config.yaml"]
```

(Runs as root inside the container; the container itself is capability-
stripped to `NET_RAW` — required for raw ICMP sockets and mtr. `traceroute`
comes from busybox in the base image as the mtr fallback.)

### 12.2 `docker-compose.yml`

```yaml
services:
  stakeout:
    build: .
    image: stakeout:latest
    container_name: stakeout
    restart: unless-stopped
    stop_grace_period: 30s
    network_mode: host
    cap_drop: [ALL]
    cap_add: [NET_RAW]
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - ./config.yaml:/etc/stakeout/config.yaml:ro
      - /path/on/host/stakeout:/data
    healthcheck:
      test: ["CMD", "/usr/local/bin/stakeout", "-healthcheck", "-config", "/etc/stakeout/config.yaml"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s
```

No `public_proxy` network (host networking; not needed). No ports (binds
loopback itself). No `version:` key. No secrets anywhere in this stack.

### 12.3 `config.example.yaml`

Working default config matching §3 defaults with these targets:

- ICMP: `cloudflare` 1.1.1.1, `google` 8.8.8.8 (5s)
- TCP: `cloudflare-443` 1.1.1.1:443, `quad9-443` 9.9.9.9:443 (15s)
- DNS: query `example.com.` types [A, AAAA]; resolvers `cloudflare`
  1.1.1.1:53 public, `google` 8.8.8.8:53 public (10s), plus a commented-out
  template for a `local`-group resolver (e.g. a router or LAN DNS filter —
  non-independent by definition)
- HTTPS: `cloudflare` https://cp.cloudflare.com/generate_204 expect 204,
  `gstatic` https://www.gstatic.com/generate_204 expect 204 (15s)
- `wan.capacity_mbps: 0` (congestion detection off until the real link
  capacity is filled in), `public_ip_url: "https://api.ipify.org"`
- incidents/diagnostics/retention: the §3 defaults, written out explicitly.

### 12.4 `README.md`

Concise operator doc: what it is (one paragraph), capability & hardening
summary, endpoints, config quick-reference, persistence layout, deployment
via `examples/docker-compose.yml` or the systemd unit, verification curls
(`127.0.0.1:9099/healthz`, `/metrics`, `/api/v1/status`), how to read an
incident record, retention behavior, and the Prometheus/vmagent scrape
examples. (In the OSS repo this role is filled by the top-level README.md
and docs/.)

## 13. Testing requirements

All tests hermetic — **no real network, no real /proc, no sleeps for
correctness** (use injected clocks/short windows where needed; probe network
tests may use `127.0.0.1` listeners created by the test).

- `config`: valid example file loads (test parses the actual
  `config.example.yaml`); every validation rule has a rejecting case; error
  messages carry YAML paths; unknown keys rejected.
- `probe`: scheduler starts/stops without goroutine leaks (`goleak`-style
  manual check: count before/after), slow probe doesn't delay other probers,
  overrun skips ticks; TCP prober against local listener (success, refused,
  timeout); DNS prober against a `miekg/dns` test server (NOERROR, SERVFAIL,
  truncation→TCP retry, timeout); HTTPS prober against `httptest.NewTLSServer`
  (expected status, wrong status, TLS failure via plain-HTTP listener, phase
  fields populated); ICMP prober constructor + error mapping unit-testable
  parts (raw-socket integration is not unit-testable without NET_RAW — guard
  with `t.Skip` unless the socket opens).
- `netstate`: fake `/proc/net/route` + `/sys/class/net` fixture dirs: route
  parsing (present/absent/multiple routes), carrier, counters, missing files.
- `engine`: table-driven classifier tests for EVERY rule in §6.3 including
  the gateway-responsiveness gate, the local-resolver-only-failure →
  upstream_failure case, and congestion requiring capacity; state machine:
  open debounce (exactly one incident after N evals), close debounce,
  recovery_aborted keeps ID, reclassification keeps ID, restart resume keeps
  ID and doesn't close on empty window, no duplicate opens.
- `journal`: append+read round-trip, active save/load/clear, corrupt
  active.json recovery, prune by age, prune by size, prune never deletes
  active, restart recovery integration (Open → ActiveIncident).
- `diag`: allowlist argv construction (no shell), output cap truncation,
  timeout kills process (use a fake slow binary in t.TempDir via a shell
  script on PATH — the test may create scripts; the PRODUCTION allowlist may
  not), seq > max refused, failures counted not raised.
- `metrics`: cardinality invariant test — after recording synthetic results
  for every family/error class and engine/diag hooks, gather the registry
  and assert every metric's label names/values ⊆ the fixed sets of §9;
  `RecordResult` never panics on unknown family (drops + logs).
- `server`: httptest for all three endpoints + 405s.
- Integration-style (`cmd/stakeout` or `internal/engine`): fake probers
  driving a full open→diagnose→recover→close incident through engine +
  real journal in t.TempDir + fake diag; assert exactly one incident file,
  correct event sequence, and restart-resume with the same ID.

Quality gates (run at integration): `gofmt -l` clean, `go vet ./...` clean,
`go test -race ./...` green.

## 14. Assumptions of record

1. Router/AP telemetry is out of scope; gateway probing is
   ICMP-with-responsiveness-gate only, so ICMP-silent routers are handled.
2. Resolvers in the `local` group (LAN or tunnel-reached) are treated as
   non-independent: their failure alone never corroborates `dns_outage`.
3. IPv4-only for ICMP/route discovery; DNS may query AAAA records. IPv6
   probing is a roadmap item.
4. Linux-only: default-route/interface state comes from `/proc` and `/sys`.
5. stakeout stores no secrets and requires none.
