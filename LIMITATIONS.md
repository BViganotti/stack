# Limitations

Stack deliberately ships a documented subset. This file is part of the
contract: missing features are not hidden behind fake results.

## TCP

* No window scaling. Advertised windows are 16-bit; large bandwidth-delay
  products are therefore bounded by 64 KiB unless configured buffers are
  smaller. The SYN advertises only MSS.
* No SACK recovery. SACK-permitted and SACK options are parsed for inspection
  but the sender retransmits from `snd_una`.
* No timestamps/TCP Fast Open/SYN cookies.
* ACKs are immediate (one per data segment); delayed ACK is not implemented.
* No path-MTU discovery. MSS is configured and clamped; IPv4 fragmentation is
  available at the IP layer but not used for TCP path discovery.
* URG is parsed and ignored; urgent data is not delivered specially.
* Retransmission is a single oldest-unacked timer, not per-segment timers.
* The connection aborts after a bounded retransmission budget rather than
  offering a configurable user timeout.
* No simultaneous-close data edge cases beyond the implemented state machine;
  no keepalive probing.
* The endpoint accepts a single SYN and does not implement accept queues with
  SYN flood protection beyond a hard connection cap.
* RTO is integer microseconds; no clock granularity below 1 µs.

## IPv4/ICMP

* IPv4 options are opaque and checked for length/alignment only. Source
  routing, record-route and security options are not interpreted. Fragmenting a
  packet with options copies them but does not set the copied bit.
* No dynamic MTU discovery; fragment size is caller/link configured.
* Reassembly rejects overlap rather than implementing the OS-dependent
  first/last-wins policies.
* ICMP redirects, router advertisements/solicitations, timestamps and address
  mask messages are parsed as opaque types but do not change state.
* No IPsec, multicast routing, IGMP, IPv6 or NAT.

## ARP and link layer

* Ethernet II only; 802.1Q tags are recognized as an EtherType but not stripped.
* No VLAN membership, STP/RSTP, LLDP, link aggregation or promiscuous capture.
* The learning-bridge table exists and is tested, but the demo topology uses
  point-to-point links (one bridge per link equivalent).
* ARP has no probe/announce duplicate-address detection; DHCP DECLINE
  quarantine is the only conflict mechanism.
* Link model has no per-flow queues, reverse-path asymmetry, bit errors or
  corruption (FCS corruption is tested at the parser level).

## DNS

* ASCII mnemonic subset (letters/digits/hyphen/underscore); internationalized
  names are not implemented. Compression is parsed but not used on output.
* No DNSSEC validation, EDNS negotiation, zone transfers, dynamic update,
  delegation/referral recursion or full root resolution. The resolver sends to
  one configured server and retries.
* No negative caching beyond the in-memory response cache; TTLs are capped.
* DNS over TCP, DoH and DoT are not implemented.

## DHCP

* BOOTP/DHCP subset only; no relay agent chains, vendor options, classless
  static routes, PXE boot filenames or server discovery by broadcast address.
* Lease database is in memory and disappears on reset.
* No ARP conflict probe before offering an address; DECLINE/expiry handling is
  real but there is no persistent lease store.

## Simulation

* One deterministic event loop and a small topology (≤64 nodes, ≤128 links).
  No distributed simulation or real-time fidelity claims.
* Link serialization uses a simple bytes/bandwidth calculation; there is no
  MAC contention/backoff model, physical preamble, inter-frame gap or full
  duplex collision model.
* RTT/jitter are microsecond-integer approximations; no hardware timestamps.
* The demo runs one DHCP client, one DNS/file server and one router. The
  library supports more, but there is no generic topology editor/import in v1.
* The simulator is not a security sandbox for untrusted code; it is a
  deterministic model of the in-repo stack.

## Studio

* The browser UI is served only on loopback, requires the capability token and
  uses no external assets. It is not multi-user, has no persistence and no
  authentication accounts.
* One simulation is active at a time; SSE snapshots are periodic (120 ms) rather
  than a guaranteed packet-per-event feed.
* Canvas animation is illustrative of real trace events, not a packet capture
  of a real kernel.
* No mobile-native app, no WebSocket, no TLS. HTTP/SSE on loopback is the
  product boundary.

## Platform/tooling

* The launcher auto-opens a browser with `open`, `xdg-open` or `cmd start`. If
  no browser opener is available, it prints the capability URL; set
  `STACK_NO_OPEN=1` to suppress the attempt.
* Playwright and Node are test-only tools and are not part of the Rust binary.
* Benchmarks are single-machine wall-clock measurements, not a performance
  guarantee or a cross-platform comparison.
