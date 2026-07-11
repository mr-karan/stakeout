# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-07-11

### Added

- Initial release: a single Go binary that continuously probes the local
  gateway, WAN, DNS, and HTTPS paths and classifies degradations into
  evidence-backed incident hypotheses.
- Probe families: gateway ICMP (with a responsiveness gate for routers that
  never answer ping), independent multi-target ICMP, TCP connect, DNS
  (multiple resolvers with `local`/`public` grouping), and HTTPS (full
  DNS/connect/TLS/TTFB phase timing).
- Incident state machine (`healthy` / `degraded` / `incident`) with
  consecutive-evaluation debounce on both open and close, reclassification
  handling, and recovery-abort handling.
- Classifier producing one of six classifications —
  `local_network`, `wan_outage`, `dns_outage`, `upstream_failure`,
  `congestion_suspected`, `unknown` — each with fixed reason codes and a
  `low`/`medium`/`high` confidence level.
- Restart-safe incident IDs: an active incident survives a process restart
  with the same ID and a `resumed_after_restart` journal event.
- Durable JSONL incident journal with atomic active-incident state
  (write-temp-fsync-rename) and age/size-based retention pruning that never
  touches the active incident.
- Bounded, rate-limited on-incident diagnostics: allowlisted `mtr`
  (`traceroute` fallback) capture and a netstate/evidence snapshot, with a
  fixed per-incident cap and output-size cap.
- Low-cardinality Prometheus metrics (`stakeout_*`) covering probe results,
  ICMP RTT/jitter/loss, DNS rcode counts, HTTPS phase timings, link/route/
  interface counters, incident state, and diagnostic failures.
- HTTP server exposing `/metrics`, `/healthz`, and `/api/v1/status`
  (loopback-only by default; `allow_non_loopback` config flag to opt out).
- Single static binary with a `-healthcheck` mode for container health
  checks, and `NET_RAW`-only container hardening.

[0.1.0]: https://github.com/mr-karan/stakeout/releases/tag/v0.1.0
