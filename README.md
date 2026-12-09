# Stack

**A local browser TCP/IP workbench.** Stack builds Ethernet, ARP, IPv4, ICMP,
UDP, TCP, DNS and DHCP from scratch in Rust (standard library only), runs them
over a deterministic simulated network, and exposes the whole thing in an
original browser Studio with packet inspection, TCP state, and congestion plots.

No external crates. No external network stack. No internet at runtime. No CDN.

```
cargo run --release -p stack-studio
```

The launcher binds an embedded HTTP/SSE server to `127.0.0.1` on a random port,
prints a one-time capability URL, and opens your default browser. Everything is
served from assets compiled into the binary.

## What is inside

| Crate | Responsibility |
|---|---|
| `stack-link` | Ethernet II frames, FCS, MAC addresses, ARP, learning bridge |
| `stack-ip` | IPv4, checksums, TTL, fragmentation/reassembly, ICMP, routing, distance vector |
| `stack-tcp` | TCP headers/options, state machine, sliding window, RTO, Reno congestion control |
| `stack-app` | UDP, socket table, DNS client/server, DHCP-like leases, file transfer |
| `stack-sim` | Deterministic event loop, impaired links, hosts, routers, traces, metrics |
| `stack-studio` | Loopback HTTP/SSE server, JSON, token auth, embedded Studio UI |

## The Studio

* Topology canvas with live packet animation.
* Packet inspector with decoded headers and a bounded hex view.
* TCP connection table, per-connection state machine and Reno `cwnd` plot.
* Deterministic run/pause/step/reset with a visible seed.
* DHCP lease, DNS answer and file-transfer evidence.

The browser is only a view. Every protocol path is testable headlessly.

## Reliability, honestly

Stack implements a documented TCP subset: active/passive open, sequence and
acknowledgement handling, sliding window, bounded out-of-order reassembly,
single timer retransmission with Karn's rule, fast retransmit/recovery, Reno
congestion control, FIN teardown and reset. It is validated with thousands of
deterministic lossy transfers and a 1,000-case malformed-input sweep. See
`docs/PROTOCOLS.md` and `LIMITATIONS.md` for the precise subset and known gaps.

## Development

```
make test          # debug tests
make test-release  # release tests
make bench         # self-timed benchmarks, real results only
make fuzz          # deterministic mutation sweep
make build         # release build
```

Rust stable, workspace, std only. See `CONTRIBUTING.md` for invariants and
testing rules.

## License

MIT. See `LICENSE`.
