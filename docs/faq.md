# FAQ

### Why does stakeout need root / NET_RAW?

ICMP echo (ping) requires a raw socket on Linux unless you use the
unprivileged "datagram" ICMP socket type (`ping_group_range` / `net.ipv4.
ping_group_range`), which `stakeout` doesn't use yet — see the roadmap in the
README. In the meantime, the container runs with **every** Linux capability
dropped except `NET_RAW`, which is the minimum needed to open a raw ICMP
socket. It does not need `NET_ADMIN`, filesystem-wide root, or any other
privilege. On bare metal, grant the capability to the binary instead of
running the whole process as root:

```bash
sudo setcap cap_net_raw+ep /usr/local/bin/stakeout
```

Unprivileged (datagram) ICMP support is planned so root/`NET_RAW` becomes
optional entirely.

### Why loopback-only by default?

`/metrics` and `/api/v1/status` have **no authentication** — no API key, no
TLS, nothing. That's a deliberate simplicity trade-off for a single-binary,
homelab-scale tool: adding auth means key management, rotation, and a whole
class of new failure modes for a process that's supposed to be boringly
reliable. Binding to `127.0.0.1` by default means the only thing that can
read your incident evidence is something already running on the same host —
typically a local Prometheus/VictoriaMetrics scraper or your own reverse
proxy that adds auth in front.

If you need it reachable from elsewhere, set `allow_non_loopback: true` and
put your own authenticating reverse proxy or firewall rule in front of it —
`stakeout` will refuse to start with a non-loopback `listen_addr` unless that
flag is explicitly set, so it's a deliberate opt-in rather than something
you fall into by editing one line.

### Why do classifications say "suspected" / carry a confidence level?

Because `stakeout` cannot see your ISP's network, and it's not trying to
pretend it can. It sees your gateway, a handful of ICMP/TCP/HTTPS/DNS
targets, and your own interface counters. From that vantage point, several
different real-world causes can produce the same symptom (e.g. "all WAN ICMP
failing" could be a real outage, or your ISP's edge rate-limiting ICMP under
load). Rather than assert a single cause, every verdict carries reason codes
(the specific evidence), a classification (the best-supported hypothesis),
and a confidence level (`low`/`medium`/`high`, reflecting how directly the
evidence supports that specific hypothesis). An honest `unknown` at `low`
confidence is more useful — and more trustworthy over time — than a
confident classification that turns out to be wrong.

### How do restart-safe incidents work?

The currently-active incident (if any) is written to `data_dir/state/
active.json` via write-temp-fsync-rename, so a crash or restart mid-write
can't corrupt it. On startup, `stakeout` reads that file: if an incident was
active, it resumes with the **same incident ID**, appends a
`resumed_after_restart` event to that incident's journal, and starts back in
`incident` state rather than `healthy`. It will never mint a new ID while
resuming, and it won't immediately close the resumed incident even if its
evidence window is empty right after boot — the close debounce
(`incidents.close_after`) has to elapse on fresh evidence first.

### Where does data live, and what's the retention policy?

Everything lives under `data_dir` (default `/data`):

```
state/active.json          atomic active-incident snapshot
incidents/<id>.jsonl        append-only event log for one incident
incidents/<id>/             diagnostics captures for that incident (mtr output, snapshots)
incidents/closed.jsonl      one summary line per closed incident
```

Retention prunes **closed** incidents (never the active one): first by age
(`retention.max_age_days`, default 180 days), then oldest-first by total
size (`retention.max_total_mb`, default 512 MB). Pruning runs once at
startup and every 12 hours after that.

### Can I run it on a Raspberry Pi?

Yes — official builds include `linux/arm64`, which covers any 64-bit
Raspberry Pi (Pi 3 or later running a 64-bit OS). Resource needs are modest:
a handful of goroutines doing periodic network I/O, an in-memory rolling
window per probe target, and small JSONL files on disk.

### Does it phone home?

No. `stakeout` makes exactly the network calls you configure it to make: your
ICMP/TCP/HTTPS/DNS probe targets, and — only during an active incident's
diagnostics capture, never on the hot probe path — an optional public-IP
lookup if you set `wan.public_ip_url`. There is no telemetry, update
checker, or analytics call anywhere in the binary.

### Why not just use blackbox_exporter?

`blackbox_exporter` is a great, general-purpose probing exporter, and
`stakeout` doesn't try to replace it. The difference is what happens *after* a
probe fails. `blackbox_exporter` gives you raw success/latency metrics per
probe and leaves correlation and root-cause reasoning to you (in Alertmanager
rules, dashboards, or your own head, usually at 2am during an actual
outage). `stakeout` bundles a fixed set of home-network-shaped probes with a
classifier that correlates them for you — gateway vs. WAN vs. DNS vs.
congestion — into a single evidence-backed verdict, plus a durable incident
journal with automatic diagnostics capture. If you want a general-purpose
probe exporter for arbitrary endpoints, use `blackbox_exporter`. If you want
something that watches your home connection specifically and hands you an
incident report instead of a metrics dump, that's what `stakeout` is for.
