# Contributing

Thanks for considering a contribution to `stakeout`.

## Dev setup

You need a recent Go toolchain (see `go.mod` for the minimum version). No
other tools are required to build and test:

```bash
git clone https://github.com/mr-karan/stakeout.git
cd stakeout
go build ./...
```

Running the binary locally still needs `CAP_NET_RAW` (or root) for the ICMP
probers, and `mtr` or `traceroute` on `PATH` for diagnostics captures — see
[`docs/faq.md`](docs/faq.md#why-does-stakeout-need-root--net_raw).

## Tests

All tests are hermetic — no real network access, no real `/proc`/`/sys`, no
sleeps for correctness. Run the full suite with the race detector before
opening a PR:

```bash
go test -race ./...
```

`gofmt -l .` and `go vet ./...` should both be clean.

## PR expectations

- **Tests for behavior changes.** A change to probe logic, the classifier,
  the state machine, or the journal should come with a test that would have
  caught the bug or verifies the new behavior. The classifier in particular
  is a pure function specifically so every rule is table-testable — please
  keep it that way.
- **`gofmt` clean.** Run `gofmt -w .` before committing.
- **No new dependencies without discussion.** Open an issue first if you
  think a new third-party module is warranted — this project deliberately
  keeps its dependency footprint small (`prometheus/client_golang`,
  `miekg/dns`, `golang.org/x/net`, `gopkg.in/yaml.v3`, plus the standard
  library).
- **Conventional-ish commits appreciated** (`fix:`, `feat:`, `docs:`, etc.)
  but not strictly enforced — clear, scoped commit messages matter more than
  the prefix.

## Reporting bugs / proposing features

Open a GitHub issue. For anything touching the classifier or state machine,
please include the specific evidence pattern (probe results, netstate) that
produced the behavior you're reporting or proposing — it makes writing a
regression test much faster.
