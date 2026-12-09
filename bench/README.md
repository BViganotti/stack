# Benchmarks

`stack-bench` is a self-timed harness using `std::time::Instant` and
`std::hint::black_box`. There is no criterion, no statistics package and no
fabricated curve. Every printed number is an actual measurement from the
machine that ran it.

```
cargo run --release -p stack-bench
BENCH_ITERS=1000000 cargo run --release -p stack-bench
```

The run includes:

* Ethernet II decode with FCS verification and encode with FCS.
* CRC-32/FCS and Internet checksum.
* IPv4 parse/verify and encode.
* 4 KiB fragmentation and reassembly at 600-byte MTU.
* TCP parse/verify and encode with checksum.
* UDP parse/verify and DNS query parse.
* Full deterministic demo run (DHCP + DNS + 24 KiB lossy transfer) including
  verified checksum.
* Studio snapshot serialization with 260 trace events.
* One end-to-end demo with the actual TCP retransmission counts, trace hash and
  measured wall-clock time.

`RESULTS.md` records one release run for reference. Absolute numbers vary by
CPU and compiler; relative comparisons within a single run are meaningful.
