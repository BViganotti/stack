# Simulation model

The simulator is the only source of time and randomness. Protocol code receives
an explicit `now_us` and never reads the wall clock. This is what makes replays
and the Studio demo reproducible.

## Clock and event queue

* Time is an unsigned 64-bit microsecond count.
* `EventQueue<T>` is a bounded binary min-heap ordered by
  `(time_us, insertion_seq)`. Ties are stable by insertion order; no pointer or
  hash-map order leaks into replay.
* The queue capacity is 200,000 events in the demo. A new event beyond the cap
  is dropped and counted; it never evicts an earlier local obligation.
* A heartbeat tick every 1 ms polls endpoint timers, ARP housekeeping,
  fragment expiry and application retransmission. Packet deliveries are
  separate scheduled events with per-link delay/jitter.
* The max run horizon is 60 simulated seconds. The Studio advances time in
  10–2,000 ms steps and never waits in real time.

## Randomness

One seeded xorshift64* generator owns every impairment draw. Loss, duplication,
reordering, jitter and generated demo data all consume draws in a fixed order,
so the same seed and topology produce byte-identical traces, metrics and state.
The initial sequence number of each endpoint is derived by a splitmix-style
mixer from the endpoint seed and connection counter, not from OS randomness.

## Topology

A validated `Topology` contains nodes, interfaces and two-ended links. Hosts
must have exactly one interface; routers may have up to eight. Interfaces carry
a local unicast MAC, optional static IPv4/prefix, and a link id. Node kinds are
client, server, router and switch (the switch's MAC learning table is available
to custom scenarios; the demo uses point-to-point links).

The demo topology is:

```
client 10.0.0.100/24  ── L1 1.20% loss ──  router 10.0.0.1 | 10.0.1.1  ── L2 0.50% loss ──  file-server 10.0.1.10/24
```

L1 and L2 also include delay, jitter, duplication and reorder probabilities
from `LinkConfig`. The client starts unnumbered and obtains its lease by DHCP.

## Host datapath

`Host` owns interfaces, an ARP cache/pending queue per interface, a routing
table, a bounded fragment reassembler, a UDP/TCP socket set and the built-in
application state.

1. An ingress frame is filtered by MAC (unicast to the interface, broadcast or
   multicast) and decoded.
2. ARP requests/replies update the cache. Replies flush matching pending IP
   packets up to 16 per interface.
3. IPv4 is parsed with checksum verification. Non-fragment destinations are
   routed; routers decrement TTL and emit ICMP time-exceeded at TTL ≤1. Local
   packets are delivered to ICMP, UDP or TCP.
4. Fragments destined locally go through the bounded reassembler. Routers
   forward fragments as-is.
5. UDP is demultiplexed by `(local IP, port)` with fallback to `0.0.0.0` for
   broadcast DHCP. If no socket exists, a port-unreachable ICMP is emitted for
   a non-broadcast source.
6. TCP is parsed and delivered to the endpoint keyed by 4-tuple. The endpoint
   emits SYN-ACKs, ACKs, DATA, FIN/RST and app events. Raw resets are wrapped
   in IPv4 and transmitted.
7. Outgoing IP uses longest-prefix routing, ARP next-hop resolution, an
   Ethernet II frame and a link transmission plan.

Applications run in the host: a DHCP client, DHCP server, DNS resolver, DNS
server and transfer client/server. Socket data events feed those state machines;
responses are queued as ordinary TCP/UDP/ICMP frames. There is no direct
application shortcut in the demo path.

## Links and impairments

Each `LinkRuntime` implements:

* propagation delay plus serialization delay from `bandwidth_bps`,
* bounded random jitter,
* loss in parts per million,
* duplication with an independent extra copy and delay,
* reordering via a larger delay for selected frames,
* partition (`up=false`), which drops new transmissions,
* in-flight frame/byte caps equal to the configured queue sizes.

The next-hop node for a transmission is derived from the topology, not from the
frame's IP. A malformed delivered frame is counted and dropped. Ethernet FCS is
computed on send and verified on delivery.

## Traces

`TraceLog` is a ring (30,000 entries in the demo) with monotonic indexes and a
rolling FNV-1a hash over every event ever pushed. Each event records time, node,
link, category, a bounded summary and an optional packet digest (MACs, IPs,
protocol, ports, TCP flags/seq/ack, wire length and at most 96 hex-preview
bytes). The Studio receives the newest 260 events via `/api/state` and 120 via
SSE; the ring never grows unbounded.

## Metrics

Metrics are computed from real counters, then exposed as-is:

* link frames/bytes sent, delivered and dropped; drop ppm,
* TCP connections, payload sent/received, retransmissions, fast retransmits and
  RTOs summed from connection snapshots,
* UDP delivered/dropped,
* DHCP lease count and DNS answer count,
* verified transfer bytes, checksum, completion time and throughput
  (`verified_bytes * 8 * 1e6 / elapsed_us`).

The congestion plot uses `CwndSample` values recorded by the TCP connection
whenever Reno changes cwnd/ssthresh/phase. No sample is synthesized.

## Reproducing a run

* Same `seed` + topology => equal trace hash, metrics, event count and terminal
  state. This is asserted for several seeds in
  `tests/acceptance/tests/determinism.rs`.
* The demo seed is shown in the Studio; changing it resets the simulation.
* Partitions change subsequent draws and outcomes, but remain deterministic for
  the same action sequence.
* Wall-clock timing is used only by the Studio's presentation ticker and by the
  benchmark harness; it never enters the simulation.
