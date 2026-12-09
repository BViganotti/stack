# Protocols

Stack implements the following wire formats and state machines directly from
their standards. This document records the exact subset, bounds and known
simplifications. All lengths are in bytes and all parsers return typed errors.

## Ethernet II

```
0        6        12       14                     end
+--------+--------+--------+----------------------+--------+
| dst MAC| src MAC| ethertype | payload           | FCS    |
+--------+--------+--------+----------------------+--------+
```

* IEEE 802 48-bit MAC addresses; multicast is the low bit of the first octet.
* EtherTypes: IPv4 `0x0800`, ARP `0x0806`, VLAN `0x8100` (opaque), IPv6
  `0x86dd` (opaque).
* Payload is bounded to 1500 bytes (`MAX_PAYLOAD`); jumbo frames are rejected.
* FCS is CRC-32/ISO-HDLC, appended little-endian. `decode_with_fcs` verifies it;
  `decode` accepts an FCS-less frame or Ethernet padding. Trailing padding is
  preserved as payload, as a NIC would present it, and the IP total length tells
  the upper layer where real data ends.
* Minimum frame size is not enforced (a NIC may pad); the parser accepts 14
  bytes and above.

The learning bridge uses a bounded 1024-entry MAC table with deterministic
eviction by `(last_seen, mac)` and floods unknown unicast/multicast to all ports
except ingress.

## ARP

Exactly RFC 826 Ethernet/IPv4: hardware type 1, protocol type `0x0800`,
`hlen=6`, `plen=4`, operations request/reply. Other combinations are rejected as
unsupported rather than guessed. Replies are only generated for requests whose
target is a configured local address. The cache is bounded (default 128),
ordered by IP, with 120-second entries; full caches evict the entry closest to
expiry.

Hosts queue up to 16 frames per interface while an ARP resolution is pending,
retry the request once per second and drop after three seconds. Queued packets
are flushed in arrival order when a reply resolves the next hop.

## IPv4

```
0    1    2       4       6       8   9   10     12    16     20
+----+----+-------+-------+-------+---+---+------+-----+------+---------+
|ver |ihl | dscp  | total | ident |flg|ttl|proto | csum| src  | dst     |
+----+----+-------+-------+-------+---+---+------+-----+------+---------+
| options (0..40, multiple of 4)                | payload ...         |
+-----------------------------------------------+---------------------+
```

* Version must be 4; IHL 5..15; total length at least the header and no larger
  than the supplied buffer. Trailing Ethernet padding is ignored.
* The header checksum is verified on demand and always recomputed on encode.
  The checksum covers options too.
* Reserved flag is rejected. A DF fragment with non-zero offset is rejected.
  Fragment offset is limited to 13 bits by the wire; reassembled payload is
  capped at 65,535 bytes.
* Options are opaque, length-checked and word-aligned. They are copied into
  every fragment. This stack does not interpret source routing or record-route
  options; it also does not set the copied bit when fragmenting options.
* TTL is decremented by routers; zero/TTL 1 triggers ICMP time exceeded rather
  than forwarding.
* Fragmentation uses an MTU including the IP header. Each non-final fragment's
  payload is a multiple of 8 bytes. Reassembly rejects overlaps (including
  conflicting duplicates), caps concurrent datagrams, bytes-per-datagram and
  total buffered bytes, and expires entries after 30 seconds.
* Unfragmented packets are delivered directly. A local fragment is accepted in
  any order; a router forwards fragments without reassembling them.

ICMP implements echo request/reply, destination unreachable, time exceeded and
parameter problem. Echo ID/sequence are big-endian; payload is bounded to
65,507 bytes. Error messages quote at most the first 64 bytes of the original
datagram. Unknown ICMP types are preserved opaquely for inspection.

## Routing

Static routes are longest-prefix matches; ties use lower metric, interface and
next-hop order for determinism. Connected prefixes are installed when an address
is configured (including via DHCP). The distance-vector table implements the
classic 16-hop infinity, split horizon, optional poison reverse, stale-route
withdrawal and a hard destination cap. It is a real bounded Bellman-Ford update
loop, not a decorative graph.

## UDP

RFC 768 header: source port, destination port, length, checksum. Length must be
8..65535 and no larger than the supplied IPv4 payload. A zero checksum is
accepted for IPv4; non-zero checksums are verified over the IPv4 pseudo-header.
The socket table is keyed by `(local IP, port)`, bounded by socket count and
per-socket datagram/byte queues. Full queues drop the new datagram and count it.

## TCP

The TCP subset is documented in detail in `docs/TCP.md`. In brief:

* Header and options parser: data offset 5..15, options ≤40 bytes, MSS,
  window-scale (parsed, not negotiated), SACK-permitted and SACK blocks
  (parsed, not recovered), timestamps (parsed, not used), unknown options kept.
* Active and passive open, simultaneous open fallback, sequence/ack validity,
  a 16-bit advertised window (no window scaling), per-segment ACKs, bounded
  out-of-order reassembly, RTO with Karn's rule, fast retransmit at three
  duplicate ACKs, Reno slow start/congestion avoidance/fast recovery, FIN
  teardown, RST and TIME-WAIT.
* Data is queued in a bounded send buffer and sent only within
  `min(cwnd, peer_window)`. Receive memory includes out-of-order bytes, so a
  peer cannot grow memory beyond the configured caps.
* Deliberate simplifications are listed in `LIMITATIONS.md`.

## DNS

The DNS subset is an RFC 1035 message codec with a bounded, backward-only
compression-pointer reader (≤32 hops, ≤255-byte names, ≤63-byte labels). Names
are ASCII letters/digits/hyphen/underscore, lowercased for comparison. Supported
records: A, AAAA, NS, CNAME, PTR, MX, TXT, SOA and unknown RRs preserved raw.
The codec parses the header, four sections and counts; sections are capped at
128 records each. Encoding uses no compression, which is valid and keeps output
deterministic.

The authoritative zone answers A/AAAA/CNAME/NS/PTR etc. from a bounded record
set, follows CNAME chains up to eight links, returns NXDOMAIN when the owner does
not exist and NODATA when the type does not. The resolver maintains at most 64
pending queries with retransmission/timeout, and a bounded cache keyed by name
and type with a minimum answer TTL.

## DHCP-like addresses

BOOTP fixed area (236 bytes), DHCP magic cookie `99.130.83.99`, options 1, 3, 6,
50, 51, 53, 54, 55, 61 and opaque unknowns. DISCOVER/OFFER/REQUEST/ACK/NAK,
RELEASE, DECLINE and INFORM are implemented. The server pool is inclusive,
ordered, bounded by `max_leases`, and hands out the first free address
deterministically. Wrong requests receive NAK; release and expiry free the
address; decline quarantines it for the pool's lifetime. Lease time is capped.

The client state machine is INIT → SELECTING → REQUESTING → BOUND, with
retransmission (six attempts), release and expiry. It records the subnet mask,
router, DNS server and server id for the caller; the simulator applies them to
the host interface.

## Transfer protocol

```
STK1 | type=1 | name_len:u16 | name                 (request)
STK1 | type=2 | status:u8 | length:u32 | fnv:u32 | name_len:u16 | name | body
```

Names are ≤255 ASCII bytes from `[A-Za-z0-9._-/]` with no `..`. Files are
≤8 MiB. The length is checked before allocation, and the FNV-1a checksum is
verified only after the exact declared body arrives. Errors are represented by
status (not found) or a failed client state — never by transferring a partial
file as success.
