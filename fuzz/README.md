# Fuzz harness

Stack's fuzzing is a deterministic, std-only binary rather than cargo-fuzz, so
the repository has no external dependencies and no special toolchain.

```
cargo run --release -p stack-fuzz
FUZZ_ITERS=1000000 FUZZ_SEED=1234 cargo run --release -p stack-fuzz
```

Every iteration mutates a seed corpus or generates random bytes, then exercises:

* Ethernet II / FCS decoding
* ARP
* IPv4 header parsing (with and without checksum)
* ICMP
* TCP header/options/checksum
* UDP
* DNS (including compression pointers)
* DHCP options
* transfer request/response headers
* the Studio HTTP parser
* the Studio JSON parser
* bounded IPv4 fragment reassembly

A panic in any parser aborts the process; the sweep reports counts and a rolling
digest. The harness does not accept network connections and does not write to
disk.

Corpus files are valid hand-built packets under `corpus/`. The running binary
is limited by `FUZZ_ITERS` (maximum 5,000,000) and every parser has its own hard
length/nesting limits.
