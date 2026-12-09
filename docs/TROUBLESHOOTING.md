# Troubleshooting

## The browser did not open

The launcher prints a capability URL. Open it manually. On headless systems set
`STACK_NO_OPEN=1` and use the printed URL. The server is loopback-only; a
container/remote session needs its own port forwarding and is outside the
supported product shape.

## 403 invalid or missing token

The token is in the URL (`?token=...`) and is set as an HttpOnly cookie when the
shell loads. If you open the bare port URL, the assets/API will return 403 by
design. Restart the launcher to get a fresh URL. Do not share the token.

## Port already in use

`STACK_PORT=0` (default) asks the OS for a free loopback port. If you set a
fixed port and it is occupied, unset `STACK_PORT` or choose another.

## Playwright test cannot find Chromium

The browser test requires development tooling, not product runtime:

```
cd tests/ui
npm install
npx playwright install chromium
npm test
```

If `npm` is unavailable, the Rust tests and Studio binary still work; the UI
acceptance test is skipped.

## Coverage script fails

`scripts/coverage.sh` uses the `llvm-profdata`/`llvm-cov` binaries shipped inside
the active Rust toolchain and Python 3 to parse cargo's JSON artifact stream. It
rebuilds with `-C instrument-coverage`; stale profile files can be removed with
`rm -rf target/coverage`.

## A lossy demo never completes

The demo is designed to complete under its default impairments. If you raise
loss to 100% or partition the client link and leave it cut, the TCP layer will
retry up to its bounded budget and then fail cleanly. Click **heal**, reset, or
lower loss. The simulation never spins forever.

## Transfer checksum looks unfamiliar

The transfer protocol uses FNV-1a 32-bit, displayed as `0x...`, not SHA. The
Studio's `Transfer` tab and `FINAL_REPORT` record the same value; the file name
is `payload.bin`, 24 KiB.

## `cargo build --release` warnings

The repository targets zero warnings on current stable. If a new toolchain adds
a lint, `cargo check --all-targets` shows it; formatting is pinned with
`rustfmt.toml` and `rust-toolchain.toml`.

## No CI status

By design. There is no `.github/workflows`. Run `./scripts/verify.sh` locally.
