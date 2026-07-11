# Configuration reference

`stakeout` reads a single YAML file, by convention mounted at
`/etc/stakeout/config.yaml`. Configuration is loaded and validated once at
startup — there is no hot reload in this release (see the README roadmap).
Unknown YAML keys are a hard error (fail closed): a typo in a key name
refuses to start rather than silently doing nothing.

All validation errors are reported together, each prefixed with its YAML
path, e.g. `probes.icmp[1].address: not an IPv4 literal`.

## Top level

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `listen_addr` | string | `127.0.0.1:9099` | must resolve to a loopback IP | Keep this loopback. The HTTP API has no authentication; see `allow_non_loopback` below before changing it. |
| `data_dir` | string (absolute path) | `/data` | non-empty absolute path | Where the incident journal, active-incident state, and diagnostics captures live. Mount this on persistent storage. |
| `log_level` | string | `info` | `debug` \| `info` \| `warn` \| `error` | `debug` is useful when tuning `incidents.*` thresholds; noisy in steady state. |
| `allow_non_loopback` | bool | `false` | — | Loopback-only is a deliberate security posture: `/metrics` and `/api/v1/status` carry no auth. Set `true` only if you understand you are exposing unauthenticated metrics/status on that address — e.g. behind your own reverse proxy or firewall — and are prepared to accept the risk. |
| `probes` | object | — | see below | Probe family configuration. |
| `wan` | object | — | see below | WAN capacity and public-IP lookup. |
| `incidents` | object | — | see below | Incident detection thresholds and debounce. |
| `diagnostics` | object | — | see below | On-incident `mtr`/snapshot capture. |
| `retention` | object | — | see below | Journal pruning. |

## `probes.gateway`

ICMP-echoes the current default gateway every cycle.

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `enabled` | bool | `true` | — | Disable if your router is known to never answer ICMP and you'd rather not pay the probe cost — though stakeout already excludes an unresponsive gateway from evidence automatically (see the FAQ), so this is rarely necessary. |
| `interval` | duration | `5s` | `[1s, 10m]` | How often to probe the gateway. |
| `timeout` | duration | `2s` | `> 0`, `<` interval | Per-probe timeout. |

A gateway that has never answered a single echo since boot is excluded from
all classification rules (reason code `gateway_never_responsive`) rather
than treated as evidence of a local outage — many consumer routers simply
don't answer ICMP.

## `probes.icmp[]`

At least **2** independent IPv4 targets are required — a single ICMP target
can't distinguish "target down" from "path down". Each entry:

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `name` | string | — (required) | `^[a-z0-9][a-z0-9-]{0,31}$`, unique across icmp+tcp+https | Becomes the `target` label on metrics. |
| `address` | string | — (required) | IPv4 literal only, no duplicates | Pick targets on different networks/ASes (e.g. two different public resolvers) so a single upstream failure doesn't look like a full outage. |
| `interval` | duration | `5s` | `[1s, 10m]` | |
| `timeout` | duration | `2s` | `> 0`, `<` interval | |

## `probes.tcp[]`

TCP connect-only probes (no data sent, closed immediately on success).

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `name` | string | — (required) | same rules as ICMP `name` | |
| `address` | string | — (required) | `host:port`, numeric port 1–65535 | Use IP literals to avoid conflating DNS failures with TCP failures. |
| `interval` | duration | `15s` | `[1s, 10m]` | |
| `timeout` | duration | `5s` | `> 0`, `<` interval | |

## `probes.dns`

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `query_name` | string | `example.com.` | valid FQDN (normalized to trailing dot) | Any stable, low-TTL-churn name works; this isn't validating a specific domain's uptime. |
| `query_types` | list of string | `[A]` | subset of `{A, AAAA}`, non-empty | Add `AAAA` if you want IPv6 resolution evidence even though stakeout's own ICMP/route probing is IPv4-only. |
| `interval` | duration | `10s` | `[1s, 10m]` | Applies to every resolver. |
| `timeout` | duration | `3s` | `> 0`, `<` interval | |
| `resolvers[]` | list | — (required) | see below | |

### `probes.dns.resolvers[]`

At least 1 resolver required, and **at least 1 must be `group: public`** —
without a public resolver, `stakeout` can't distinguish "my local resolver is
down" from "DNS is down everywhere."

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `name` | string | — (required) | `^[a-z0-9][a-z0-9-]{0,31}$`, unique within resolvers | |
| `address` | string | — (required) | `host:port`, port required | |
| `group` | string | — (required) | `local` \| `public` | A `local` resolver reached over any non-independent path (VPN, tunnel, your own DNS server) should stay `local` — if it's the *only* one failing, that's `upstream_failure` targeting it, never `dns_outage`. |

## `probes.https[]`

At least **2** targets required, same independence rationale as ICMP.
Redirects are never followed; TLS verification is always on (no insecure
flags exist).

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `name` | string | — (required) | same rules as ICMP `name` | |
| `url` | string | — (required) | `https://` scheme, no userinfo | Pick endpoints that return a cheap, stable status — connectivity-check style URLs (e.g. `.../generate_204`) are ideal; avoid large pages. |
| `expect_status` | int | `204` | `100`–`599` | Match whatever your chosen URL actually returns. |
| `interval` | duration | `15s` | `[1s, 10m]` | |
| `timeout` | duration | `5s` | `> 0`, `<` interval | |

## `wan`

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `capacity_mbps` | float | `0` (disabled) | `>= 0` | `0` disables `congestion_suspected` entirely. Only set this to your real, measured link capacity — guessing wrong produces false congestion hypotheses, which is worse than not classifying congestion at all. |
| `public_ip_url` | string | `""` (unset) | empty or `https://` URL | Queried **only** during diagnostics capture on an active incident, never on the hot probe path. Leave empty to disable the lookup entirely. |

## `incidents`

Thresholds and debounce for the state machine and classifier.

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `evaluation_interval` | duration | `5s` | `[1s, 10m]` | How often the classifier re-evaluates the current view. |
| `open_after_evals` | int | `3` | `>= 1` | Consecutive incident-severity evaluations required before an incident opens (flap debounce). Higher = fewer false positives, slower detection. |
| `close_after` | duration | `120s` | `>=` `evaluation_interval` | Sub-incident severity must hold continuously for this long before an incident closes. |
| `window_size` | duration | `60s` | `>=` 2× the largest configured probe interval | Rolling per-target evidence window (fail streaks, loss ratio, RTT/jitter). Must be wide enough to contain multiple samples from your slowest probe. |
| `degraded_loss_ratio` | float | `0.05` | `(0, 1]`, `<` `incident_loss_ratio` | Window loss ratio that triggers `degraded` severity. |
| `incident_loss_ratio` | float | `0.40` | `(0, 1]` | Window loss ratio that (combined with other evidence) escalates severity to `incident`. |
| `elevated_rtt` | duration | `150ms` | `> 0` | Median window RTT threshold used as congestion evidence. |
| `congestion_util` | float | `0.70` | `(0, 1]` | Fraction of `wan.capacity_mbps` throughput must reach before congestion is even considered. |

## `diagnostics`

Bounded, rate-limited on-incident capture. The only exec surface in the
binary — fixed argv, no shell, no user-controlled strings.

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `enabled` | bool | `true` | — | `false` short-circuits capture entirely: no `mtr`/`traceroute` exec, no public-IP fetch. |
| `mtr_target` | string | `1.1.1.1` | IPv4 literal | Target for the bounded `mtr` (or `traceroute` fallback if `mtr` isn't in `PATH`) capture. |
| `max_per_incident` | int | `3` | `0`–`10` | Diagnostics captures per incident before further triggers are skipped (not counted as a failure). |
| `timeout` | duration | `60s` | `> 0` | Hard deadline for one full capture (netstate snapshot + mtr/traceroute + optional public-IP lookup). A capture that hangs past this is killed. |
| `max_output_kb` | int | `256` | `>= 0` | Per-stream (stdout/stderr) cap on captured `mtr`/`traceroute` output; excess is discarded and marked `[truncated]`. |

## `retention`

| Key | Type | Default | Valid range | Guidance |
|---|---|---|---|---|
| `max_age_days` | int | `180` | `>= 1` | Closed incidents older than this are pruned (journal file + diagnostics directory). |
| `max_total_mb` | int | `512` | `>= 16` | Once total journal size exceeds this, closed incidents are pruned oldest-first. The active incident is never touched by pruning. |

## Complete annotated example

```yaml
listen_addr: "127.0.0.1:9099"
data_dir: "/data"
log_level: "info"
allow_non_loopback: false

probes:
  gateway:
    enabled: true
    interval: 5s
    timeout: 2s

  icmp:
    - name: cloudflare
      address: "1.1.1.1"
      interval: 5s
      timeout: 2s
    - name: google
      address: "8.8.8.8"
      interval: 5s
      timeout: 2s

  tcp:
    - name: cloudflare-443
      address: "1.1.1.1:443"
      interval: 15s
      timeout: 5s
    - name: quad9-443
      address: "9.9.9.9:443"
      interval: 15s
      timeout: 5s

  dns:
    query_name: "example.com."
    query_types: ["A", "AAAA"]
    interval: 10s
    timeout: 3s
    resolvers:
      - name: home-resolver
        address: "192.0.2.10:53"
        group: local
      - name: cloudflare
        address: "1.1.1.1:53"
        group: public
      - name: google
        address: "8.8.8.8:53"
        group: public

  https:
    - name: cloudflare-204
      url: "https://cp.cloudflare.com/generate_204"
      expect_status: 204
      interval: 15s
      timeout: 5s
    - name: gstatic-204
      url: "https://www.gstatic.com/generate_204"
      expect_status: 204
      interval: 15s
      timeout: 5s

wan:
  capacity_mbps: 0
  public_ip_url: "https://api.ipify.org"

incidents:
  evaluation_interval: 5s
  open_after_evals: 3
  close_after: 120s
  window_size: 60s
  degraded_loss_ratio: 0.05
  incident_loss_ratio: 0.40
  elevated_rtt: 150ms
  congestion_util: 0.70

diagnostics:
  enabled: true
  mtr_target: "1.1.1.1"
  max_per_incident: 3
  timeout: 60s
  max_output_kb: 256

retention:
  max_age_days: 180
  max_total_mb: 512
```

## Tuning cookbook

### "My router doesn't answer ping"

You don't need to do anything — a gateway that has never answered ICMP since
boot is automatically excluded from every classification rule (reason code
`gateway_never_responsive`) rather than treated as a local-network outage.
If you'd rather stop probing it entirely, set `probes.gateway.enabled:
false`.

### "Reduce false positives on flaky Wi-Fi / a noisy uplink"

Raise the debounce thresholds so single blips don't open incidents:

```yaml
incidents:
  open_after_evals: 6      # was 3 — require twice as many consecutive bad evals
  close_after: 300s        # was 120s — require a longer clean stretch before closing
```

You can also widen `window_size` (keeping it ≥ 2× your largest probe
interval) so a single dropped packet moves the loss ratio less.

### "Aggressive detection — I want to know within seconds"

Lower the same knobs:

```yaml
incidents:
  open_after_evals: 1      # fire on the very first incident-severity eval
  close_after: 30s         # close quickly once things recover
  evaluation_interval: 1s  # re-evaluate more often (keep probe intervals proportionally low too)
```

Expect more false positives from transient blips — this trades precision
for latency.

### "Enable congestion detection"

Congestion detection is off until you tell `stakeout` your real link capacity:

```yaml
wan:
  capacity_mbps: 500   # your actual, measured plan speed — not a guess
incidents:
  congestion_util: 0.70   # fraction of capacity that counts as "high throughput"
  elevated_rtt: 150ms     # RTT threshold that corroborates congestion
```

Congestion is always reported at `low` confidence and, below
`incident_loss_ratio`, at `degraded` severity — it is the one classification
that intentionally never asserts more than "suspected."
