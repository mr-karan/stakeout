# Metrics reference

`stakeout` exposes Prometheus metrics on `GET /metrics` (loopback by default —
see the README). Every metric name below is exactly what you'll see in
scraped output.

## Label-cardinality philosophy

Prometheus cardinality blows up when label values come from unbounded
sources — raw error strings, URLs, hostnames, arbitrary IPs. `stakeout` is
deliberately strict about this:

- `target` / `resolver` label values come **only** from validated config
  `name` fields (or the literal `"gateway"`) — never from a URL or hostname.
- `family`, `class`, `rcode`, `phase`, `state`, `classification`, and `kind`
  label values come **only** from small, fixed enums baked into the binary.
- The one intentional exception is `stakeout_default_route_info`'s `gateway`
  label, which is a single current gateway IP — bounded because there is
  only ever one default route at a time.
- Rich, high-cardinality evidence (error text, evidence notes, per-probe
  history) lives in the incident journal and `/api/v1/status`, not in metric
  labels.

This means every series in `/metrics` has a small, enumerable label space —
you can safely graph `stakeout_*` metrics without cardinality surprises, no
matter how long the agent has been running.

## Metric inventory

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `stakeout_build_info` | gauge, always `1` | `version`, `commit`, `goversion` | Build identification. |
| `stakeout_probe_success` | gauge, `0`/`1` | `family`, `target` | Whether the last probe for this target succeeded. |
| `stakeout_probe_duration_seconds` | histogram | `family`, `target` | Total probe duration (full cycle, including DNS/connect/TLS where applicable). |
| `stakeout_probe_errors_total` | counter | `family`, `target`, `class` | Count of failed probes by error class (`timeout`, `refused`, `unreachable`, `dns_error`, `tls_error`, `bad_status`, `no_route`, `bad_rcode`, `other`). |
| `stakeout_icmp_rtt_seconds` | histogram | `target` (incl. `gateway`) | ICMP echo round-trip time. |
| `stakeout_icmp_rtt_jitter_seconds` | gauge | `target` | Mean absolute successive RTT difference over the engine's rolling window (ICMP only). |
| `stakeout_packet_loss_ratio` | gauge | `target` | Loss ratio over the engine's rolling window. |
| `stakeout_dns_rcode_total` | counter | `resolver`, `rcode` | Count of DNS responses by rcode (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `TIMEOUT`, `OTHER`). |
| `stakeout_https_phase_duration_seconds` | gauge | `target`, `phase` (`dns`\|`connect`\|`tls`\|`ttfb`\|`total`) | Duration of each HTTPS request phase for the last probe. |
| `stakeout_link_up` | gauge | `interface` | Carrier state of the current default-route interface. |
| `stakeout_default_route_present` | gauge | — | `1` if a default route currently exists, else `0`. |
| `stakeout_default_route_info` | gauge, `1` when present | `interface`, `gateway` | Current default route identity; absent (no series) when there is no default route. |
| `stakeout_interface_receive_bytes_total` | counter | `interface` | Kernel RX byte counter for the default-route interface. |
| `stakeout_interface_transmit_bytes_total` | counter | `interface` | Kernel TX byte counter. |
| `stakeout_interface_receive_errors_total` | counter | `interface` | Kernel RX error counter. |
| `stakeout_interface_transmit_errors_total` | counter | `interface` | Kernel TX error counter. |
| `stakeout_interface_receive_dropped_total` | counter | `interface` | Kernel RX dropped-packet counter. |
| `stakeout_interface_transmit_dropped_total` | counter | `interface` | Kernel TX dropped-packet counter. |
| `stakeout_state` | gauge, `0`/`1` | `state` (`healthy`\|`degraded`\|`incident`) | Exactly one state label reads `1` at any time. |
| `stakeout_incident_active` | gauge, `0`/`1` | `classification` | Whether an incident of this classification is currently active (all six classifications pre-initialized to `0`). |
| `stakeout_incidents_total` | counter | `classification` | Count of incidents opened, by classification (all six pre-initialized). |
| `stakeout_diagnostic_failures_total` | counter | `kind` (`mtr`\|`public_ip`\|`snapshot_write`\|`netstate`) | Count of diagnostic/netstate collection failures. |

Histogram buckets (RTT and probe duration, seconds):
`[.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10]`.

## Example PromQL queries

**Availability % over the last 24h, per ICMP target:**

```promql
avg_over_time(stakeout_probe_success{family="icmp"}[24h]) * 100
```

**ICMP RTT p95, per target, over the last 5 minutes:**

```promql
histogram_quantile(0.95,
  sum(rate(stakeout_icmp_rtt_seconds_bucket[5m])) by (le, target)
)
```

**Current packet loss ratio per target:**

```promql
stakeout_packet_loss_ratio
```

**DNS query duration p95, per resolver:**

```promql
histogram_quantile(0.95,
  sum(rate(stakeout_probe_duration_seconds_bucket{family="dns"}[5m])) by (le, target)
)
```

**Incidents opened per classification, last 7 days:**

```promql
sum by (classification) (increase(stakeout_incidents_total[7d]))
```

**Is there an active incident right now, and which classification:**

```promql
stakeout_incident_active == 1
```
