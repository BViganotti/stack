# Release benchmark results

Recorded 2026-12-09 on:

* Apple M6
* macOS 27.0
* rustc 1.100.1 (20ddd017e 2026-11-25)
* `cargo run --release -p stack-bench` with default 200,000 iterations

```
stack-bench version=0.1.0 iterations=200000

ethernet_decode_fcs          ns/op=   10161.09  ops/s=       98415
ethernet_encode_fcs          ns/op=   24850.89  ops/s=       40240
crc32_fcs                    ns/op=   10661.61  ops/s=       93794
internet_checksum_1254       ns/op=    1873.40  ops/s=      533790
ipv4_parse_verify            ns/op=      52.50  ops/s=    19046409
ipv4_encode                  ns/op=     113.19  ops/s=     8835061
fragment_reassemble_4k       ns/op=    1549.52  ops/s=      645363
tcp_parse_verify             ns/op=    1803.76  ops/s=      554398
tcp_encode                   ns/op=    1798.28  ops/s=      556088
udp_parse_verify             ns/op=     733.67  ops/s=     1363002
dns_query_parse              ns/op=     228.60  ops/s=     4374529
sim_demo_full_run            ns/op= 4787333.20  ops/s=         209
studio_snapshot_260          ns/op= 2261257.30  ops/s=         442

demo_e2e state=Complete sim_us=2150000 events=2364 trace=1287
  transfer=24576 verified=true checksum=4225114412
  retrans=3 fast=3 timeouts=0
  throughput_bps=1666536 wall_ms=2.688
  trace_hash=b6bb110667ec8e53
```

The two runs recorded during development showed the same e2e checksum and trace
hash with slightly different wall times (machine load). The checksummed
Ethernet FCS path is intentionally bitwise-clear rather than table-driven; it is
not a performance claim. Protocol parse costs are dominated by exact bounds and
checksum verification.
