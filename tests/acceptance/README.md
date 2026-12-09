# Acceptance suite

Run from the repository root:

```
cargo test -p stack-acceptance
cargo test -p stack-acceptance -- --nocapture
```

These tests use only the workspace crates. They do not contact a network, an
external stack or a test oracle.

| File | Purpose |
|---|---|
| `tcp_state_machine.rs` | 100 handshake/teardown cases over varied loss, duplication, MSS and close direction; transitions and final CLOSED asserted |
| `tcp_lossy_transfer.rs` | 1,000 deterministic lossy/reordering transfers of 256–2,048 B; byte equality, protocol checksum, drops and retransmissions asserted |
| `tcp_congestion.rs` | Reno history bounds/ordering on real ACK feedback; demo cwnd samples |
| `host_datapath.rs` | ARP pending/expiry, ICMP echo, router TTL forwarding and time-exceeded |
| `golden_invariants.rs` | independent slow checksum/CRC references, UDP/TCP pseudo-header checks, fragmentation round trips, DNS wire golden, LPM |
| `apps_integration.rs` | transfer sizes/statuses, DNS CNAME/NXDOMAIN/cache/retry, DHCP lifecycle, UDP checksum |
| `bounded_memory.rs` | hard caps for queues, reassembly, OOO data, UDP sockets, DHCP leases, TCP buffers, event/trace rings |
| `determinism.rs` | identical trace hash/metrics for equal seeds; distinct traces for distinct seeds; partitions; heavy loss |
| `studio_snapshot.rs` | JSON snapshot schema, verified transfer, cwnd history, link controls, parseability |
| `malformed_inputs.rs` | 1,000 random/mutated/truncated inputs across every parser; no panic |

`common/mod.rs` is a deterministic endpoint-pair channel with configurable loss,
duplication, delay/jitter and poll-driven RTO timers. It is used by the TCP
tests. The test-only loss/duplication is drawn from `stack-sim`'s seeded PRNG so
failures are reproducible by case index.
