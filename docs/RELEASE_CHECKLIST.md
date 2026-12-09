# Release checklist

Run these from the repository root. There is no CI; this list is the local gate.

1. `cargo fmt --check`
2. `cargo build --release` — must finish with zero warnings
3. `cargo test` — all unit/acceptance tests
4. `cargo test --release` — optimized tests
5. `cargo build --examples`
6. `./scripts/verify.sh` — formatting, builds, tests, dependency audit, 10k fuzz
7. `FUZZ_ITERS=1000000 cargo run --release -p stack-fuzz` — extended sweep
8. `./scripts/coverage.sh` — record the measured coverage total
9. `cargo run --release -p stack-bench` — capture the real benchmark output
10. `cd tests/ui && npm test` — Playwright: run demo, cut/heal, transfer evidence,
    TCP/cwnd, packet inspector, node inspector, reset/step, zero console errors
11. Verify `git status` is clean; count commits with `git rev-list --count HEAD`
12. Confirm `.github/workflows` does not exist
13. Update `FINAL_REPORT.md` with the actual numbers from steps 8–10 and 11
14. Commit, tag `v0.1.0`, push to the public remote

The release is not complete if any test is skipped, if a benchmark number is
copied rather than measured, or if the browser test fails. Missing features must
remain documented in `LIMITATIONS.md`; do not mark them as done.
