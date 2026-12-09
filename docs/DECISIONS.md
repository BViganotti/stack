# Design decisions

## Standard library only

Every protocol, codec, JSON parser, HTTP server, SSE stream, PRNG, event queue
and UI asset is in-repo. This removes supply-chain and runtime-download risk and
forces the bounds to be visible. Development-only Node/Playwright is kept under
`tests/ui` and never linked into the product.

## Deterministic event loop, not threads

Time is a `u64` microsecond counter and all work is serialized on one event
queue. Endpoint timers and application state machines are polled at a fixed
heartbeat. This makes trace hashes and lossy-transfer results reproducible and
avoids lock-order or scheduler-dependent tests. The only threads are the
Studio's HTTP/ticker loop, which locks one shared state.

## Own TCP rather than an external stack

The mission is a workbench for the stack, not a wrapper. The TCP state machine
exposes its send/receive buffers, sequence points, RTO estimator, cwnd samples
and loss counters directly, so the UI can inspect evidence that an off-the-shelf
stack would hide. A documented subset with real invariants is preferred to a
fake full TCP.

## Soundness over throughput

Parsers check lengths before indexing, validate checksums where appropriate,
cap every collection and return typed errors. Deliberate costs (bitwise CRC,
immediate ACKs, overlap rejection) are accepted for auditability. Benchmarks
report the resulting real numbers rather than an aspirational claim.

## Deterministic impairments

Loss/dup/reorder/jitter are integer draws from one seeded PRNG in topology order.
The model is intentionally simple and documented in `SIMULATION.md`; it is not
claimed to be a hardware channel emulator.

## Browser Studio, no CLI product

The launcher has no subcommands and no interactive terminal. It binds loopback,
generates a capability token, opens the browser and serves embedded assets. A
headless library and examples remain available for tests, benchmarks and batch
simulation, which is the permitted role of a CLI in this repository.

## Honest application evidence

The transfer protocol carries a length and FNV-1a checksum. The UI only shows a
verified result after the client receives exactly that body and checksum. DHCP
lease rows, DNS answers, frame drops, cwnd samples and retransmission counts come
from the running state, never from a mock. Missing features are listed in
`LIMITATIONS.md`.

## One public repository, no CI

Commits are the unit of vertical progress; each slice has tests. Pushing is part
of delivery when a remote exists. CI/CD is explicitly excluded, so the local
`scripts/verify.sh` is the release gate.
