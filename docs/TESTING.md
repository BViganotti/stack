# Testing and verification

Stack is verified headlessly first; the browser is a view over the same
deterministic state. No external protocol oracle is used. Tests combine known
wire vectors, independent slow reference implementations, state-machine
invariants and seeded property sweeps.

## Commands

```
cargo test                 # debug tests across the workspace
cargo test --release       # release tests
cargo build --release      # zero-warning release build
cargo run --release -p stack-bench
FUZZ_ITERS=1000000 cargo run --release -p stack-fuzz
cd tests/ui && npm test    # Playwright Studio acceptance
cargo test -p stack-acceptance
```

## Acceptance matrix

| Area | Where | What is proven |
|---|---|---|
| 100 handshake/teardown cases | `tests/acceptance/tests/tcp_state_machine.rs` | varied loss/dup/MSS/close direction; all state transitions; both ends CLOSED |
| 1,000 lossy transfers | `tests/acceptance/tests/tcp_lossy_transfer.rs` | 256–2048 B files, 0–4% loss, 0–1.2% duplication, reorder; byte equality and protocol checksum |
| 1,000 malformed inputs | `tests/acceptance/tests/malformed_inputs.rs` | every parser returns cleanly; no panic on random/mutated/truncated data |
| Fragmentation/reassembly | `tests/acceptance/tests/golden_invariants.rs` | random sizes/MTU, reverse order, checksums; overlap rejection in unit tests |
| Checksums/FCS | `stack-ip`, `stack-link`, golden test | independent slow reference for 0–300 bytes and CRC known vectors |
| DNS/DHCP/transfer | `stack-app` unit + `apps_integration.rs` | CNAME/NXDOMAIN, retries/cache, lease lifecycle, transfer status/corruption |
| Bounded memory | `tests/acceptance/tests/bounded_memory.rs` | queues, reassembly, OOO buffer, UDP caps, DHCP pool, TCP send buffer, event ring |
| Determinism | `tests/acceptance/tests/determinism.rs` | identical trace hash/metrics for same seed; partitions; heavy loss |
| Simulation demo | `stack-sim` unit + example | DHCP → DNS → lossy 24 KiB transfer, verified checksum, retransmissions > 0 |
| Browser | `tests/ui/demo.js` | real Playwright run of the Studio: run/pause/reset, transfer evidence, cwnd canvas, packet inspector, node click, zero console errors |
| HTTP/auth | `stack-studio` unit tests | token required, POST header + JSON content type, 403/415/400 paths, SSE initial snapshot, security headers |
| Fuzz | `fuzz/` | 100k+ mutated parser inputs per run, deterministic digest |
| Benchmarks | `bench/` | measured parse/checksum/fragmentation/TCP/JSON/demo timings, real results |

## Deterministic properties

* TCP sequence helpers are exercised across wrap-around.
* Reassembly never accepts overlapping fragments and never exceeds configured
  bytes/datagrams.
* Out-of-order data is accepted only when contiguous and is bounded by both
  segment count and bytes.
* Reno invariants: slow start adds ACKed bytes; congestion avoidance adds one
  MSS per window; fast retransmit triggers exactly at the third duplicate ACK;
  timeout resets cwnd to one MSS and halves ssthresh (minimum 2 MSS).
* The simulator's trace hash is stable for the same seed and changes for a
  different seed.
* Event queue and trace ring caps are hard; full queues drop new work rather
  than growing.

## No fake results

The transfer checksum in the Studio is the FNV-1a of the actual bytes built by
`FileCatalog` and verified by `TransferClient`. The cwnd chart is the actual
`CwndSample` log from the TCP connection. The drop count is the link runtime's
count of dropped transmissions. Benchmarks are wall-clock `Instant`
measurements printed by `stack-bench`; the recorded numbers in
`bench/RESULTS.md` come from an actual run.

## Coverage

Line coverage is measured with the Rust toolchain's LLVM instrumentation
(`-C instrument-coverage`, `llvm-profdata`, `llvm-cov`) when available; the
exact command and number are recorded in `FINAL_REPORT.md`. No coverage number
is invented. Coverage is not a substitute for the invariant tests above.
