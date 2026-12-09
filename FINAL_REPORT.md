# Final report

Stack is complete for the v1 mission: a std-only Ethernet/ARP/IPv4/ICMP/UDP/
TCP/DNS/DHCP stack on a deterministic simulated network, with a loopback
browser Studio for topology, packet inspection, TCP state and real Reno
congestion plots.

## Definition of Done

| # | Requirement | Status / evidence |
|---|---|---|
| 1 | `cargo build --release` zero warnings | passed; `cargo build --release` finishes cleanly |
| 2 | `cargo test` and `cargo test --release` pass | 228 tests each, 0 failed (workspace, including acceptance crate) |
| 3 | Acceptance tests in PLAN | 100 handshake/teardown cases, 1,000 lossy transfers, fragmentation/checksum/golden, DNS/DHCP/transfer integration, bounded memory, determinism |
| 4 | 1,000 malformed inputs fail cleanly | `malformed_inputs.rs`: 1,000 random/mutated/truncated inputs across every parser; no panic; additional 100k fuzz sweep |
| 5 | Browser Studio opens and demo works via Playwright | `tests/ui/demo.js` passes against the release binary, seed 424242 (run + cut/heal + step/reset + verified transfer + cwnd + packet + node inspection, zero console errors) |
| 6 | README, docs, CHANGELOG, LICENSE, LIMITATIONS, FINAL_REPORT | all present |
| 7 | FINAL_REPORT lists LOC, commits, tests, coverage, benchmarks, gaps | this document |
| 8 | Repo committed and pushed | `https://github.com/BViganotti/stack` (`master`), pushed through final delivery |
| 9 | No external crate, no CI, no CLI-only product | `cargo tree` audit shows only workspace crates; no `.github/workflows`; product is the Studio + library |

## Test summary

* **228** Rust tests in the workspace (debug and release), 31 test binaries.
* **100** deterministic TCP handshake/teardown scenarios over varied loss,
  duplication, MSS and close direction.
* **1,000** deterministic lossy/duplicating/reordering file transfers
  (256–2,048 B); byte equality, protocol checksum, actual drops and
  retransmissions asserted.
* **1,000** malformed inputs through Ethernet/FCS, ARP, IPv4, ICMP, TCP, UDP,
  DNS, DHCP, transfer, HTTP, JSON and bounded reassembly.
* **1,000** deterministic link impairment/queue plans.
* 10 demo seeds complete with verified 24 KiB transfers; a loss matrix
  (0–40% on the client link) terminates cleanly.
* Real Playwright browser acceptance with the lossy demo and every interactive
  control path.

## Coverage

Measured with the Rust toolchain's LLVM instrumentation:

```
Regions:   14,609 total, 2,192 missed, 85.00%
Functions:  1,158 total,   184 missed, 84.11%
Lines:     12,085 total, 1,858 missed, 84.63%
```

Reproduce with `./scripts/coverage.sh`. The measured source set includes inline
`#[cfg(test)]` modules and excludes acceptance tests, examples, fuzz, bench and
build paths. Full details: `docs/COVERAGE.md`.

## Size / LOC

Measured with `wc -l` over tracked source, excluding `target/` and
`node_modules/`:

| Counted set | Lines |
|---|---:|
| Production Rust (crate files excluding inline `#[cfg(test)]` blocks) | 16,026 |
| Embedded Studio HTML/CSS/JS | 1,721 |
| **Shippable stack + UI** | **17,747** |
| Inline Rust unit tests | 3,561 |
| Acceptance test crate | 2,358 |
| Fuzz + benchmark harnesses | 429 |
| All Rust (production + tests/tools) | 22,374 |
| Documentation (`docs/`, README, CHANGELOG, LIMITATIONS, this report) | 1,546 |

The 17,747-line shippable count is inside PLAN's 17–18k target. The additional
test/tooling lines are verification and measurement code, not filler.

## Commits

**102 commits** at the time this report was refreshed (`git rev-list --count HEAD`; `101` before the refresh commit),
one per vertical slice/documentation/test unit. Every commit was built and
tested locally as it was written; the repository has no CI. The public remote is
`BViganotti/stack` and the final state is pushed to `master`.

## Benchmarks (final release run)

Apple M6, macOS 27.0, rustc 1.100.1, default 200,000 iterations:

| Benchmark | ns/op | ops/s |
|---|---:|---:|
| Ethernet decode + FCS | 10,161.09 | 98,415 |
| Ethernet encode + FCS | 24,850.89 | 40,240 |
| CRC-32/FCS | 10,661.61 | 93,794 |
| Internet checksum (1,254 B) | 1,873.40 | 533,790 |
| IPv4 parse + verify | 52.50 | 19,046,409 |
| IPv4 encode | 113.19 | 8,835,061 |
| Fragment + reassemble 4 KiB @600 MTU | 1,549.52 | 645,363 |
| TCP parse + verify | 1,803.76 | 554,398 |
| TCP encode | 1,798.28 | 556,088 |
| UDP parse + verify | 733.67 | 1,363,002 |
| DNS query parse | 228.60 | 4,374,529 |
| Full demo run | 4,787,333 | 209 runs/s |
| Studio snapshot (260 events) | 2,261,257 | 442 snapshots/s |

End-to-end demo: **24,576 B verified**, FNV-1a `4225114412`, 2,364 events,
1,287 trace entries, **3 retransmissions**, **3 fast retransmits**, 0 timeouts,
1,666,536 bps measured over 2.15 simulated seconds, 2.688 ms wall time, trace
hash `b6bb110667ec8e53`. Full raw output: `bench/RESULTS.md`.

## Deliverables

* Six protocol/simulation crates plus embedded Studio, all std-only.
* Original UI with topology animation, event log, packet hex inspector, TCP
  state machine, cwnd/ssthresh chart, transfer/DHCP/DNS evidence, node views,
  link cut/heal and loss controls.
* 100/1,000/1,000 acceptance sweeps, bounded-memory and determinism tests.
* Seeded fuzz harness with valid packet corpus; 100,000-input final run.
* Self-timed benchmark harness and recorded results.
* Runnable examples for fragmentation, TCP handshake, DNS and the full demo.
* README, architecture, protocols, TCP, simulation, testing, API, security,
  coverage, UI, FAQ, troubleshooting, limitations and changelog docs.
* MIT license, Makefile, rustfmt/clippy files, stable toolchain pin.
* No CI/CD directories, no external Rust dependencies, no runtime downloads.

## Gaps (honest)

TCP v1 deliberately omits window scaling, SACK recovery, timestamps, delayed
ACKs, SYN cookies, Fast Open and PMTU discovery. IPv4 options are opaque; no
IPv6, multicast routing, VLAN/STP, DNSSEC/EDNS, DHCP relay/persistence or
generic GUI topology editor. The link model is deterministic and simpler than
hardware (no CSMA backoff/preamble). The Studio is single-simulation,
loopback-only and periodic-SSE rather than packet-per-event. Details and
consequences: `LIMITATIONS.md`.

## Reproduce

```
cargo build --release
cargo test
cargo test --release
./scripts/verify.sh
FUZZ_ITERS=1000000 cargo run --release -p stack-fuzz
cargo run --release -p stack-bench
./scripts/coverage.sh
cd tests/ui && npm test
cargo run --release -p stack-studio
```

The launcher prints and opens a capability URL; no terminal interaction is
required. Set `STACK_NO_OPEN=1` for headless runs.
