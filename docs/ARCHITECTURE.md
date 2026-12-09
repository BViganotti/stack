# Architecture

Stack is a layered, deterministic TCP/IP implementation plus a local Studio.
It deliberately avoids external crates, OS networking (except the loopback
Studio HTTP listener), and any runtime asset downloads.

```
                         browser
                            │ HTTP/SSE (127.0.0.1, token)
                    ┌───────▼────────┐
                    │ stack-studio   │  JSON, assets, snapshots
                    └───────┬────────┘
                    ┌───────▼────────┐
                    │ stack-sim      │  event loop, topology, traces
                    └───┬───┬───┬────┘
             ┌──────────┘   │   └────────────┐
       ┌─────▼─────┐  ┌─────▼─────┐  ┌────────▼────┐
       │ stack-app │  │ stack-tcp │  │ stack-link  │
       │ DNS DHCP  │  │ state/RTO │  │ Ethernet ARP│
       │ UDP xfer  │  │ Reno      │  │ MAC bridge  │
       └─────┬─────┘  └─────┬─────┘  └─────────────┘
             └──────┬───────┘
              ┌─────▼─────┐
              │ stack-ip  │ IPv4 ICMP routing
              └───────────┘
```

## Dependency direction

`link` and `ip` are leaves. `tcp` depends on `ip` for addresses and the
pseudo-header checksum. `app` depends on `ip`/`tcp`. `sim` depends on all
protocol crates. `studio` depends on `sim` and exposes snapshots. No crate
depends on `studio`; the protocol core is headless.

## Determinism

* One simulation clock in microseconds (`u64`).
* A binary min-heap keyed by `(time, insertion_seq)`; ties are stable.
* One seeded `xorshift64*` PRNG owned by the simulation. Every loss, delay
  jitter, duplication and reorder decision is drawn from it.
* No wall clock inside protocol or simulation logic. `std::time` appears only
  in benchmarks and the Studio's UI refresh loop.
* Hosts do not iterate hash maps in observable order: packet demux and event
  lists use ordered maps/sorted vectors.
* The same seed and topology produce byte-identical trace hashes.

## Memory and malformed input

Every parser takes `&[u8]` and returns `Result<_, Error>`; no parser indexes
without a bounds check. Limits are explicit constants:

* Ethernet frame payload ≤ 1500 bytes (jumbo rejected).
* IPv4 total length ≤ 65,535, options ≤ 40 bytes.
* TCP options ≤ 40 bytes; reassembly bounded by bytes and segment count.
* DNS name labels ≤ 63, message ≤ 65,535, compression pointers bounded.
* HTTP header block ≤ 16 KiB, body ≤ 64 KiB, header count ≤ 64.
* Trace and log buffers are ring buffers with fixed capacities.

## Studio security

The server binds `127.0.0.1` only, generates a 128-bit token from the OS random
device, requires it for API/SSE requests, and sets a `SameSite=Strict` cookie.
POST endpoints require the token header and a JSON content type. There is no
outbound networking and no file serving from disk: assets are `include_bytes!`.
