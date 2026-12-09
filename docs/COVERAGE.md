# Coverage

Measured with the Rust toolchain's LLVM instrumentation; no fake or estimated
percentage is used.

## Reproduction

```
./scripts/coverage.sh
```

The script:

1. rebuilds the workspace with `-C instrument-coverage`,
2. runs every workspace test with `LLVM_PROFILE_FILE` in `target/coverage/`,
3. parses `cargo test --no-run --message-format=json` for the 20 test binaries,
4. merges profiles with the toolchain's `llvm-profdata`,
5. reports with the toolchain's `llvm-cov` while ignoring acceptance tests,
   examples, fuzz, bench and build paths.

## Result (2026-12-09)

```
Regions:   14,612 total, 2,237 missed, 84.69% covered
Functions:  1,158 total,   187 missed, 83.85% covered
Lines:     12,088 total, 1,899 missed, 84.29% covered
```

Selected files (line coverage):

| File | Lines | Missed | Coverage |
|---|---:|---:|---:|
| `stack-link/src/ethernet.rs` | 242 | 16 | 93.39% |
| `stack-ip/src/checksum.rs` | 89 | 1 | 98.88% |
| `stack-ip/src/ipv4.rs` | 451 | 36 | 92.02% |
| `stack-tcp/src/seq.rs` | 15 | 0 | 100.00% |
| `stack-tcp/src/connection.rs` | 936 | 155 | 83.44% |
| `stack-tcp/src/congestion.rs` | 147 | 38 | 74.15% |
| `stack-app/src/dns.rs` | 906 | 224 | 75.28% |
| `stack-app/src/udp.rs` | 274 | 20 | 92.70% |
| `stack-sim/src/simulation.rs` | 631 | 107 | 83.04% |
| `stack-sim/src/trace.rs` | 200 | 3 | 98.50% |
| `stack-studio/src/state.rs` | 484 | 13 | 97.31% |
| `stack-studio/src/http.rs` | 346 | 40 | 88.44% |
| `stack-studio/src/server.rs` | 417 | 85 | 79.62% |
| **TOTAL** | **12,088** | **1,899** | **84.29%** |

The total includes inline `#[cfg(test)]` modules (unit tests live in the same
files) and binary entry points that are exercised by integration tests rather
than unit tests. It does not include the Playwright browser test, which is not a
Rust test target. Missing coverage is concentrated in error display branches,
some defensive paths and the launcher `main` (tested indirectly by Playwright
and the server integration tests).

Coverage is a complement to, not a substitute for, the invariant acceptance
suite: deterministic lossy transfers and bounded-memory sweeps are stronger
evidence than a percentage for this project.
