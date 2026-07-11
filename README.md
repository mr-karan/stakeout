<h1 align="center">stakeout</h1>

<p align="center"><b>a stakeout on your home internet — it watches, records, and keeps the evidence.</b></p>

<p align="center">
  <a href="https://goreportcard.com/report/github.com/mr-karan/stakeout"><img src="https://goreportcard.com/badge/github.com/mr-karan/stakeout" alt="Go Report Card"></a>
  <a href="https://github.com/mr-karan/stakeout/actions/workflows/ci.yml"><img src="https://github.com/mr-karan/stakeout/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/mr-karan/stakeout/releases/latest"><img src="https://img.shields.io/github/v/release/mr-karan/stakeout" alt="Latest release"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/mr-karan/stakeout" alt="License: MIT"></a>
</p>

<p align="center">
  <img src="docs/images/dashboard.png" width="900" alt="stakeout's Grafana dashboard: WAN health state, availability, per-target RTT and packet loss, DNS resolution timing, HTTPS phase breakdown, and an incident timeline — captured from a live deployment">
</p>

`stakeout` is a self-hosted agent that runs inside your home network and
continuously probes your LAN gateway, WAN, DNS resolvers, and HTTPS paths. When
things go wrong, it doesn't just alert you — it **classifies** the degradation
into an evidence-backed hypothesis (`wan_outage`, `dns_outage`,
`local_network`, `congestion_suspected`, `upstream_failure`, or an honest
`unknown`), carries a confidence level with every classification, and keeps a
durable incident journal with bounded on-incident diagnostics (`mtr`, route/
interface/WAN-IP snapshots). It never asserts "your ISP is at fault" — it
hands you the evidence so your ISP ticket writes itself.

## Why stakeout?

Uptime checkers like [Gatus](https://github.com/TwiN/gatus) or
[Uptime Kuma](https://github.com/louislam/uptime-kuma) answer one question:
**is my site up, as seen from wherever the checker runs?** That's usually a
cloud VM, checking your *outward-facing* services.

`stakeout` answers a different question, from a different vantage point: **is my
own internet connection healthy, as seen from inside my house?** Is my ISP
lying about "no outage in your area"? Is it my DNS resolver, not the whole
link? Is my own upload saturated and I'm blaming the ISP for congestion I
caused? A blackbox exporter or ping graph shows you *that* something failed;
`stakeout` tries to tell you *what kind* of something.

The evidence philosophy is deliberately humble:

- Every classification carries **reason codes**, structured **evidence**, and
  a **confidence level** (`low` / `medium` / `high`).
- `stakeout` never asserts a root cause it can't support. Where the evidence is
  ambiguous, it reports `unknown` with low confidence rather than a confident
  lie.
- Rich evidence lives in the incident journal and status API, not in metric
  labels — Prometheus cardinality stays low and dashboards stay boring.

## Features

- **Probe families**: gateway ICMP (with responsiveness-gating — a router
  that never answers ping is excluded from evidence, not treated as an
  outage), independent multi-target ICMP, TCP connect, DNS (multiple
  resolvers, local vs. public groups), and HTTPS (full DNS+TCP+TLS+TTFB phase
  timing, redirects never followed).
- **Incident state machine** with flap debounce: `healthy` → `degraded` →
  `incident` transitions require consecutive evaluations to fire and to
  clear, so a single blip never opens or closes an incident.
- **Six classifications**: `local_network`, `wan_outage`, `dns_outage`,
  `upstream_failure`, `congestion_suspected`, `unknown` — each with reason
  codes and a confidence level.
- **Restart-safe incident IDs**: an in-flight incident survives a process
  restart with the same ID; it is never silently closed or duplicated.
- **Durable JSONL journal** per incident, plus bounded on-incident
  diagnostics: a rate-limited `mtr`/`traceroute` capture, and a snapshot of
  route/interface/WAN-IP state at the time of the incident.
- **Low-cardinality Prometheus metrics** — label values come only from
  validated config names and small fixed enums, never raw error text, URLs,
  or arbitrary IPs.
- **Single static binary**, no runtime dependencies beyond `mtr`/
  `traceroute` for diagnostics.
- **NET_RAW-only container** — runs with every other Linux capability
  dropped; the only privilege it needs is raw ICMP sockets.

## Quickstart

### Docker

```bash
docker run -d \
  --name stakeout \
  --network host \
  --cap-drop ALL \
  --cap-add NET_RAW \
  -v $(pwd)/config.yaml:/etc/stakeout/config.yaml:ro \
  -v stakeout-data:/data \
  ghcr.io/mr-karan/stakeout:latest
```

> [!NOTE]
> `--network host` is required so `stakeout` can inspect your host's real
> default route and interface counters. `NET_RAW` is the *only* capability it
> needs — everything else is dropped.

### Docker Compose

See [`examples/docker-compose.yml`](examples/docker-compose.yml) for a
ready-to-run stack (health check included). Copy it next to your config and
run:

```bash
docker compose up -d
```

### Bare metal + systemd

Download a [release binary](https://github.com/mr-karan/stakeout/releases/latest)
(or `go install github.com/mr-karan/stakeout/cmd/stakeout@latest`), drop your
config at `/etc/stakeout/config.yaml`, and install
[`examples/stakeout.service`](examples/stakeout.service):

```bash
sudo cp stakeout /usr/local/bin/stakeout
sudo cp examples/stakeout.service /etc/systemd/system/stakeout.service
sudo systemctl daemon-reload
sudo systemctl enable --now stakeout
```

`stakeout` needs `CAP_NET_RAW` (or root) for ICMP; see
[`docs/faq.md`](docs/faq.md#why-does-stakeout-need-root--net_raw) for how to grant
just the capability instead of running as root.

### First contact

Once it's running, check in on it:

```bash
curl -s localhost:9099/api/v1/status | jq
```

This is a read-only JSON snapshot of the current state, active incident (if
any), and per-family probe summaries — no scraping or dashboard required to
see what `stakeout` currently believes about your network.

## Configuration

Config is a single YAML file, loaded once at startup (no hot reload in this
release — see [Roadmap](#roadmap)). Unknown keys are rejected at load time.
The most important knobs:

| Key | Default | Meaning |
|---|---|---|
| `probes.icmp[]` | — (min 2 required) | Independent IPv4 ICMP targets for WAN reachability evidence. |
| `probes.tcp[]` | — (min 2 required) | TCP connect-only targets (`host:port`). |
| `probes.https[]` | — (min 2 required) | HTTPS targets with full phase timing. |
| `probes.dns.resolvers[]` | — (min 1, ≥1 `public`) | DNS resolvers, grouped `local` or `public`. |
| `incidents.open_after_evals` | `3` | Consecutive incident-severity evaluations before an incident opens. |
| `incidents.close_after` | `120s` | Sub-incident severity held this long before an incident closes. |
| `incidents.window_size` | `60s` | Rolling evidence window per target (must be ≥ 2× the largest probe interval). |
| `wan.capacity_mbps` | `0` (disabled) | Link capacity for `congestion_suspected` detection. |
| `retention.max_age_days` | `180` | Closed incidents older than this are pruned. |
| `retention.max_total_mb` | `512` | Oldest-first pruning once journal size exceeds this. |
| `allow_non_loopback` | `false` | Refuse a non-loopback `listen_addr` unless explicitly set `true`. |

> [!WARNING]
> `listen_addr` defaults to `127.0.0.1:9099` and stays loopback-only by
> design — the HTTP API has no authentication (see
> [docs/faq.md](docs/faq.md#why-loopback-only-by-default)). Setting
> `allow_non_loopback: true` exposes unauthenticated metrics and incident
> evidence on the network; only do this behind your own reverse proxy or
> firewall.

See [`docs/configuration.md`](docs/configuration.md) for every key, its type,
valid range, and tuning guidance.

## Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/metrics` | GET | Prometheus exposition format. |
| `/healthz` | GET | `200 ok` if a probe result has been recorded in the last 60s, else `503 stale`. |
| `/api/v1/status` | GET | JSON `StatusSnapshot`: current state, active incident, per-family probe summaries, recent incidents. |

All other methods on these paths return `405`. See
[`docs/metrics.md`](docs/metrics.md) for the full metric reference.

## Grafana

The dashboard shown at the top of this page is included at
[`examples/grafana-dashboard.json`](examples/grafana-dashboard.json) — import
it and pick your Prometheus/VictoriaMetrics data source when prompted. Pair it
with the scrape configs in [`examples/`](examples/) (including a vmagent setup
whose disk-backed remote-write buffers through the very WAN outages `stakeout`
records).

## How classification works

Every evaluation cycle, `stakeout` builds a view of all recent probe evidence
(per-target fail streaks, window loss ratios, RTT, netstate: link/route/
throughput) and runs it through a pure classifier function against a fixed,
priority-ordered rule set (carrier/route checks first, then gateway-
corroborated local issues, then WAN/DNS/upstream patterns, then congestion,
then an honest `unknown` safety net). Each verdict carries:

- a **classification** — one of the six above,
- a **confidence** — `low`, `medium`, or `high`, reflecting how directly the
  evidence supports that classification (e.g. a dead network carrier is
  `high` confidence; a gateway-corroborated local issue is `medium`; anything
  resting on a single ambiguous signal is `low`),
- **reason codes** and structured **evidence** — the exact probe summaries
  and netstate facts that produced the verdict.

An incident only opens after the verdict holds for `open_after_evals`
consecutive evaluations (flap debounce), and only closes after sub-incident
severity holds for `close_after`. Example `opened` event from the journal:

```json
{
  "ts": "2026-03-15T14:23:01Z",
  "incident_id": "inc-20260315-142301-9f3a",
  "event": "opened",
  "state": "incident",
  "classification": "wan_outage",
  "confidence": "high",
  "evidence": {
    "reason_codes": ["gateway_healthy", "wan_icmp_failing", "https_failing"],
    "probes": [
      { "family": "icmp", "target": "cloudflare", "fail_streak": 4, "loss_ratio": 1.0, "last_err_class": "timeout" },
      { "family": "icmp", "target": "google", "fail_streak": 4, "loss_ratio": 1.0, "last_err_class": "timeout" },
      { "family": "https", "target": "cloudflare-204", "fail_streak": 3, "loss_ratio": 0.8, "last_err_class": "timeout" }
    ],
    "link_up": true,
    "has_route": true,
    "gateway_responsive": true
  },
  "diag_files": []
}
```

The gateway answered (link/route are fine, so this isn't `local_network`),
but every independent WAN ICMP target and the HTTPS targets are failing —
that pattern is `wan_outage`, and because ICMP and HTTPS both failed the
confidence is `high`.

## stakeout vs. the alternatives

These tools are complementary, not competing — they answer different
questions from different vantage points.

| | stakeout | blackbox_exporter | Smokeping | Gatus / Uptime-Kuma |
|---|---|---|---|---|
| Vantage point | Inside your home network | Wherever Prometheus runs | Wherever it's installed | Wherever it's installed |
| Primary question | Why is *my* connection degraded? | Is this endpoint reachable? | What's the latency/loss trend? | Is my service up? |
| Output | Classified incidents with evidence + confidence | Raw probe metrics | Latency/loss graphs | Uptime %, alerts |
| Incident journal | Yes, durable + diagnostics | No | No | Partial (status history) |
| Alerting | Not yet (webhooks on roadmap) | Via Alertmanager | No | Yes, built-in |
| Best used | As the local-vantage witness, alongside the others | Generic remote probing | Long-term latency trending | Public status pages / alerting |

If you already run blackbox_exporter or Smokeping against your own services,
keep them — `stakeout` fills the gap they can't: a witness sitting *inside* your
network, producing incident evidence instead of just graphs.

## Requirements & limitations

- **Linux only.** Reads `/proc/net/route` and `/sys/class/net/*` directly;
  no macOS/Windows support.
- **IPv4 ICMP only** in this release; IPv6 is on the roadmap.
- **Root or `CAP_NET_RAW`** required for raw ICMP sockets; unprivileged
  (datagram) ICMP is on the roadmap.
- **No authentication** on the HTTP endpoint. It binds to loopback only by
  default for exactly this reason — see
  [docs/faq.md](docs/faq.md#why-loopback-only-by-default).

## Roadmap

- IPv6 ICMP and route discovery
- Unprivileged (datagram) ICMP, dropping the `NET_RAW` requirement
- Webhook / notification hooks on incident open, reclassify, and close
- Hot config reload

## Development

```bash
go test -race ./...
```

PRs welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md) for dev setup and
expectations.

## License

MIT — see [`LICENSE`](LICENSE).

---

Extracted from my homelab; the original design doc is at
[`docs/DESIGN.md`](docs/DESIGN.md).
