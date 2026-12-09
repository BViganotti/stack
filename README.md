# Stack

**A local browser TCP/IP workbench.** Stack implements Ethernet, ARP, IPv4,
ICMP, UDP, TCP, DNS and DHCP from scratch in Rust — standard library only — runs
them on a deterministic simulated network, and exposes the whole stack in an
original browser Studio with packet inspection, TCP connection state and real
Reno congestion plots.

No external crates. No external network stack. No runtime downloads, CDN or
external fonts. No terminal interaction.

```
cargo run --release -p stack-studio
```

The launcher binds `127.0.0.1` on a free port, prints a capability URL, and
opens your default browser. Everything visible is compiled into the binary.

## What you can do

1. Press **Run demo**.
2. Watch the client boot: DHCP DISCOVER/OFFER/REQUEST/ACK, then an ARP lookup,
   DNS query and a 24 KiB file transfer through two impaired links.
3. Open **Transfer** to see the verified size, FNV-1a checksum, DHCP lease and
   DNS target.
4. Open **TCP** to inspect each endpoint, its state machine and the measured
   Reno congestion window series.
5. Select a log entry to decode Ethernet/IP/transport fields and dump the wire
   bytes.
6. Click a node for interfaces, routes, ARP counts and application state.
7. Cut/heal a link or move its loss slider. **Step** advances 50 ms; **Reset**
   restarts with the seed in the top bar.

The demo is deliberately lossy. Retransmissions in the UI are produced by
actual sequence/ACK handling, not a scripted animation.

## Workspace

| Crate | Responsibility |
|---|---|
| `stack-link` | Ethernet II, FCS, MAC addresses, ARP, learning bridge, bounded queues, link parameters |
| `stack-ip` | IPv4, checksums, TTL, fragmentation/reassembly, ICMP, longest-prefix routing, distance vector |
| `stack-tcp` | TCP codec/options, state machine, sliding window, RTO, fast retransmit, Reno, endpoint/listeners |
| `stack-app` | UDP sockets, DNS codec/zone/resolver, DHCP-like leases, transfer protocol, sockets facade |
| `stack-sim` | Deterministic event loop, hosts/routers, ARP, link impairments, traces, metrics, built-in apps |
| `stack-studio` | Loopback HTTP/SSE server, capability token, JSON, embedded Studio UI |

The dependency direction is one-way: protocol crates are headless and testable
without the simulator or Studio. See `docs/ARCHITECTURE.md`, `docs/PROTOCOLS.md`
and `docs/TCP.md`.

## Reliability, honestly

Stack implements a documented TCP subset:

* active/passive open, SYN/SYN-ACK/ACK, simultaneous-open fallback
* cumulative ACKs, sliding window, bounded out-of-order reassembly
* RTO with Karn's rule and exponential backoff
* three-duplicate-ACK fast retransmit and Reno slow start / congestion
  avoidance / fast recovery
* graceful FIN teardown, TIME-WAIT, RST and abort on retransmission exhaustion

It is validated by 100 handshake/teardown scenarios, 1,000 deterministic lossy
file-transfer traces, 1,000 malformed inputs, deterministic replay hashes and a
real Playwright browser test. Deliberate gaps (no window scaling, SACK
recovery, timestamps, delayed ACKs, SYN cookies, PMTU) are listed in
`LIMITATIONS.md`.

## Verification

```
make build                 # cargo build --release, zero warnings
make test                  # debug workspace tests
make test-release          # release workspace tests
make acceptance            # invariant + property tests
make fuzz                  # 100k deterministic parser mutations
make bench                 # real wall-clock measurements
make examples              # build all examples
make ui-test               # Playwright Studio test (Node dev tooling)
```

The acceptance suite lives in `tests/acceptance/`; the browser test and its
development-only npm metadata live in `tests/ui/`. `bench/RESULTS.md` records a
real release run; `docs/TESTING.md` explains the matrix. `FINAL_REPORT.md`
contains the final LOC, commit, test, coverage, benchmark and gap summary.

There is no CI/CD and no `.github/workflows` — all commands above are local and
reproducible.

## Configuration

Environment variables (no CLI subcommands):

| Variable | Default | Meaning |
|---|---|---|
| `STACK_PORT` | `0` | loopback port; 0 chooses a free port |
| `STACK_SEED` | `0x5eed1234` | deterministic demo seed |
| `STACK_NO_OPEN` | unset | do not auto-open the browser |

The server requires a 128-bit random capability token. POST controls require
the token header and JSON content type. CSP, cookie and HTTP bounds are in
`docs/SECURITY.md`.

## License

MIT. See `LICENSE`.
