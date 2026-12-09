# Stack — Implementation Plan

Status: ready for one-shot implementation.

## Mission

Stack is a local browser TCP/IP workbench: a real Ethernet → ARP → IPv4 → ICMP →
UDP/TCP → DNS stack running over a deterministic simulated network, with packet
inspection, connection state and congestion visualization.

No database, no CRDT, no crash analysis, no observability, no CLI product.

## Product shape

- `stack-link`: Ethernet/ARP frames, links, loss/reorder/duplication.
- `stack-ip`: IPv4, fragmentation, ICMP, routing tables.
- `stack-tcp`: TCP state machine, retransmission, RTO, congestion control.
- `stack-app`: UDP/TCP sockets, DNS, DHCP, file transfer.
- `stack-sim`: deterministic event-driven network simulator and traces.
- `stack-studio`: local loopback HTTP/SSE Studio with embedded assets.
- `examples/`: topologies and traffic scripts.
- `tests/`, `fuzz/`, `bench/`.

The user-facing product is the Studio and the library. A CLI may exist only for
tests, benchmarks and batch simulations.

## Scope

### In v1
- Ethernet frames, MAC addressing, ARP.
- IPv4 header, checksum, TTL, fragmentation/reassembly, ICMP echo.
- Static routing and a small distance-vector protocol.
- UDP.
- TCP: handshake, sequence/ack, sliding window, retransmission, RTO, congestion
  control, teardown, reset.
- DNS resolver over UDP; DHCP-like address assignment.
- A sockets-like API and a file transfer demo.
- Deterministic network simulation: delay, loss, reorder, duplication, partitions.
- Packet trace, connection state, congestion window, retransmission timeline.
- Browser topology, packet animation, packet inspector, state machine and plots.

### Out of v1
- Real kernel integration, raw sockets, TLS/QUIC, IPv6, BGP, full DNS zones.
- External network stacks or packet libraries.
- Databases, CRDTs, crash analysis, observability.

## Architecture

```
stack/
  Cargo.toml
  crates/
    stack-link/
      src/ethernet.rs
      src/arp.rs
      src/link.rs
    stack-ip/
      src/ipv4.rs
      src/icmp.rs
      src/route.rs
    stack-tcp/
      src/tcp.rs
      src/reassembly.rs
      src/congestion.rs
    stack-app/
      src/socket.rs
      src/dns.rs
      src/dhcp.rs
      src/transfer.rs
    stack-sim/
      src/event.rs
      src/topology.rs
      src/impairment.rs
      src/trace.rs
    stack-studio/
      src/server.rs
      src/json.rs
      src/assets.rs
  assets/
  examples/
  tests/ fuzz/ bench/
```

Rust std only. Own JSON, HTTP/SSE, packet codec and UI assets.

## LOC budget (target 17–18k)

| Module | LOC |
|---|---:|
| Ethernet/ARP/link | 1,600 |
| IPv4/ICMP/routing | 1,800 |
| TCP/reassembly/congestion | 3,000 |
| UDP/DNS/DHCP/sockets | 2,000 |
| Simulation/impairments | 1,800 |
| Trace/metrics | 1,200 |
| Studio server/API | 1,200 |
| UI/topology/packet inspector | 2,200 |
| Tests/fuzz/bench | 1,800 |

## Milestones and commit ranges

### P0 Scaffold (commits 1–8)
Cargo workspace, test harness, README, LICENSE, Makefile, no CI, no crates.

### P1 Link layer (commits 9–20)
Ethernet frames → MAC → ARP → link model → checksums → frame tests.

### P2 IP layer (commits 21–34)
IPv4 → checksum → TTL → fragmentation/reassembly → ICMP → routing → tests.

### P3 TCP (commits 35–54)
Handshake → sequence/ack → sliding window → retransmission/RTO → congestion →
teardown → state-machine tests.

### P4 Applications (commits 55–66)
UDP → sockets → DNS → DHCP-like assignment → file transfer → end-to-end tests.

### P5 Simulation and traces (commits 67–78)
Event loop → delay/loss/reorder/duplication → partitions → trace format →
metrics → deterministic replay.

### P6 Studio (commits 79–92)
HTTP/JSON/SSE → embedded assets → topology → packet animation → inspector →
connection state → congestion plots.

### P7 Hardening (commits 93–108)
1,000 lossy traces → malformed frame fuzz → bounded queues → benchmarks → docs →
FINAL_REPORT.

## Testing

- 100 handshake/teardown cases match the TCP state machine.
- File transfer preserves bytes under 1,000 lossy/reordering traces.
- Retransmission/RTO/congestion invariants hold; no unbounded queues.
- Fragmentation/reassembly round-trip; checksums reject corruption.
- 1,000 malformed frames/packets fail cleanly.
- Deterministic traces from seeds.
- Studio Playwright: transfer file across a lossy link.

## Acceptance criteria

- Build zero warnings; tests pass.
- TCP/transfer invariants and lossy tests pass.
- Packet trace and UI work.
- No external crates; no external stack; no CI; no CLI-only product.

## Risks and fallbacks

- TCP is deep: implement a documented subset, but state machine and reliability
  invariants must be real.
- Congestion behavior: implement Reno-style control and measure; no fake curves.
- Simulation fidelity: document link model; deterministic invariants are the bar.
