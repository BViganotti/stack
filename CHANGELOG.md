# Changelog

All notable changes to Stack are documented here. The format follows
Keep a Changelog and the project uses a pre-1.0 `0.x` scheme.

## [0.1.0] — 2026-12-09

### Added

- Std-only Cargo workspace with `stack-link`, `stack-ip`, `stack-tcp`,
  `stack-app`, `stack-sim` and `stack-studio`.
- Ethernet II framing with MAC addressing, multicast/broadcast rules,
  CRC-32/ISO-HDLC FCS verification and generation.
- ARP request/reply wire codec and a bounded, expiring ARP cache.
- Learning bridge MAC table, link statistics, bounded frame queues and
  deterministic link impairment planning (delay, serialization, jitter, loss,
  duplication, reordering, partitions).
- IPv4 address/prefix parsing, header checksum, TTL, opaque word-aligned
  options, fragment generation and an overlap-safe bounded reassembler.
- ICMP echo request/reply, destination unreachable, time exceeded and parameter
  problem with checksums and bounded quoted data.
- Longest-prefix static routing and a distance-vector table with 16-hop
  infinity, split horizon, poison reverse and withdrawals.
- TCP segment codec with flags, MSS/WS/SACK/timestamp/unknown options and
  pseudo-header checksums; serial sequence arithmetic; RFC 6298 RTT/RTO
  estimation; bounded out-of-order receive buffer; Reno congestion control.
- TCP active/passive open, handshake retransmission, sliding window, per-segment
  ACKs, out-of-order reassembly, RTO retransmit with Karn's rule, fast
  retransmit, FIN teardown, TIME-WAIT, RST and bounded abort.
- Deterministic TCP endpoint with listeners, ephemeral ports, generated ISS and
  accepted-connection queue.
- UDP codec and bounded socket demultiplexer with checksum verification and
  queue drop counters.
- DNS message codec with bounded compression pointers, A/AAAA/NS/CNAME/PTR/MX/
  TXT/SOA/unknown records, authoritative zone server (CNAME chains, NXDOMAIN,
  NODATA), retransmitting resolver and TTL cache.
- DHCP-like client/server with DISCOVER/OFFER/REQUEST/ACK/NAK, RELEASE, DECLINE,
  INFORM, deterministic pool, bounded leases and expiry.
- Checksummed file-transfer protocol with bounded catalog, status responses and
  client verification.
- Unified sockets facade over UDP and TCP with stable ids and typed events.
- Deterministic xorshift64* PRNG, stable min-heap event queue, impaired link
  runtime, topology validation and host/router datapath with ARP resolution,
  forwarding, ICMP, fragmentation, UDP/TCP delivery and built-in apps.
- Headless simulation demo: DHCP lease, DNS answer and a verified 24 KiB
  transfer over lossy links, with trace hash, metrics, partition controls and
  real cwnd samples.
- Loopback Studio HTTP/SSE server with capability token, cookie, constant-time
  comparison, CSRF-resistant control endpoint, bounded HTTP parser, JSON codec
  and embedded original HTML/CSS/JS.
- Browser workbench: live topology and packet animation, event log, packet
  inspector with hex dump, TCP state/cwnd plots, transfer/DHCP/DNS evidence,
  node inspector, link cut/heal and loss controls, deterministic step/reset.
- Auto-open launcher and environment configuration (`STACK_PORT`, `STACK_SEED`,
  `STACK_NO_OPEN`).
- Acceptance suite: 100 handshake/teardown cases, 1,000 lossy file transfers,
  1,000 malformed inputs, bounded-memory invariants, deterministic replay,
  independent checksum/CRC/fragmentation checks and app integration tests.
- Real Playwright Studio acceptance test and development-only npm metadata.
- Deterministic in-repo fuzz harness with five valid seed packets.
- Self-timed benchmark harness and recorded release results.
- Runnable examples for fragmentation, TCP handshake, DNS and the full demo.
- Documentation: architecture, wire protocols, TCP subset, simulation model,
  testing, library/Studio API, security, limitations and this changelog.
- MIT license, Makefile, rustfmt/clippy config and zero-CI policy.

### Design decisions

- Standard library only at build and runtime; the Studio assets are compiled
  into the binary and served solely from loopback.
- All buffers, tables, queues, caches, reassembly entries, trace rings and
  retransmission budgets have explicit caps.
- Protocol code never reads the wall clock; simulation time is injected so
  deterministic replay is a testable property.
- Every displayed congestion/retransmission/drop number comes from an actual
  stack counter; no synthetic curve or fabricated throughput is shown.
- Browser tooling (Playwright/Node) is development-only and is not required to
  build or run the product.

### Hardening

- Added bounded-memory acceptance sweeps for link queues, fragment reassembly,
  out-of-order TCP data, UDP sockets, DHCP pools, TCP send buffers, event queues
  and trace rings.
- Fixed an unbounded ephemeral UDP bind path: the socket cap is now enforced
  before port allocation.
- Added independent slow checksum/CRC reference tests, golden DNS wire bytes,
  reverse-order fragmentation/reassembly and TCP/UDP pseudo-header checks.
- Added real Reno congestion-history invariants and a deterministic 1,000-case
  lossy-transfer sweep that asserts actual drops and retransmissions occurred.
- Added real Playwright coverage for run/pause/step/reset, cut/heal controls,
  transfer evidence, TCP/cwnd rendering, packet inspection and node selection.
- Measured LLVM line coverage (84.63%) and recorded the reproducible command.
- Added local `scripts/verify.sh` (build/tests/examples/dependency audit/10k
  fuzz) and `scripts/coverage.sh`; no CI workflows are created.
