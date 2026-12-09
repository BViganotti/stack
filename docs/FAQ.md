# FAQ

### Is this a real TCP/IP stack?

It is a real in-process implementation of the protocols with real sequence
numbers, checksums, timers, retransmission and congestion control. It is not a
kernel stack and does not grant raw sockets. The subset is documented in
`docs/PROTOCOLS.md`, `docs/TCP.md` and `LIMITATIONS.md`.

### Does the simulator touch the real network?

No. The only socket is the Studio's loopback HTTP listener. Simulated nodes
exchange frames through a deterministic in-memory event queue. There is no
internet access at runtime and no DNS/HTTP traffic beyond the browser talking
to 127.0.0.1.

### Why a browser UI instead of a CLI/TUI?

The mission is a workbench with packet animation, state-machine and congestion
visualization. A loopback HTTP/SSE server plus embedded assets delivers that
without a terminal product. A CLI exists only for tests, benchmarks and batch
examples.

### Are the loss/congestion results fake?

No. Losses are draws from a seeded impairment model; drops are counted on the
actual transmission path. Retransmissions occur because sequence/ACK logic
detects missing data. The cwnd chart is the connection's recorded
`CwndSample` history. The transfer is only marked verified after the exact body
length and FNV-1a checksum match. See `docs/TESTING.md`.

### Why FNV-1a instead of SHA-256?

The demo checksum detects transfer corruption and is cheap and deterministic in
std-only Rust. It is not a cryptographic authenticity mechanism; this is a local
workbench, not a secure file service.

### Why no external crates?

The rules require standard library only. The project consequently has its own
JSON, HTTP/SSE, PRNG, event queue and protocol codecs, each with explicit bounds
and tests. Development-only Playwright/Node lives under `tests/ui`.

### Why does TCP lack SACK/timestamps/window scaling?

Those are deliberate v1 omissions. Implementing a partial, untested version
would be worse than a documented subset. The sender advertises only MSS; missing
features and their consequences are listed in `LIMITATIONS.md`.

### Can I change the topology or add nodes?

The library supports a validated `Topology` with up to 64 nodes; the v1 Studio
ships the demo topology. There is no graphical topology editor. You can build
custom scenarios with the library and examples; keeping the Studio's guaranteed
demo path sound is prioritized.

### Is the capability token secure?

It is a random loopback capability with constant-time comparison, HttpOnly
SameSite cookie and CSRF-resistant control POSTs. It is not a multi-user
authentication system. Do not expose the port. See `SECURITY.md`.

### How do I reproduce the exact browser result?

Use the seed shown in the Studio and the steps in `tests/ui/demo.js` or click
Reset with that seed after a run. Same seed plus same control actions produces
the same trace hash; the determinism tests assert this.

### Where are the benchmark and coverage numbers?

`bench/RESULTS.md` records a real release run; `docs/COVERAGE.md` records the
LLVM measurement (84.29% lines at the time of writing); `FINAL_REPORT.md` gives
the final summary and commands. Numbers are measured, not estimated.

### What is not in scope?

No databases, CRDTs, crash analysis or observability product; no TLS/QUIC/IPv6/
BGP/real kernel integration; no external stack or packet library. See
`REQUIREMENTS.md` and the repository mission.
