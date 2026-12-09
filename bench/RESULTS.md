# Release benchmark results

Recorded 2026-12-09 on:

* Apple M6
* macOS 27.0
* rustc 1.100.1 (20ddd017e 2026-11-25)
* `cargo run --release -p stack-bench` with default 200,000 iterations

```
ethernet_decode_fcs          ns/op=    6305.64  ops/s=      158588
ethernet_encode_fcs          ns/op=   12597.25  ops/s=       79382
crc32_fcs                    ns/op=    6243.91  ops/s=      160156
internet_checksum_1254       ns/op=     868.89  ops/s=     1150898
ipv4_parse_verify            ns/op=      32.73  ops/s=    30551843
ipv4_encode                  ns/op=      57.21  ops/s=    17478507
fragment_reassemble_4k       ns/op=     576.17  ops/s=     1735590
tcp_parse_verify             ns/op=     866.36  ops/s=     1154252
tcp_encode                   ns/op=     887.49  ops/s=     1126767
udp_parse_verify             ns/op=     370.72  ops/s=     2697423
dns_query_parse              ns/op=     108.65  ops/s=     9203724
sim_demo_full_run            ns/op= 2817475.00  ops/s=         355
studio_snapshot_260          ns/op= 2291092.70  ops/s=         436
demo_e2e state=Complete sim_us=2150000 events=2364 trace=1287
  transfer=24576 verified=true retrans=3 fast=3 timeouts=0
  throughput_bps=1666536 wall_ms=2.710
  trace_hash=b6bb110667ec8e53
```

The checksummed Ethernet FCS path is intentionally bitwise-clear rather than
table-driven; it is not a performance claim. Protocol parse costs are dominated
by the exact bounds checks and checksum verification that the soundness tests
exercise.
