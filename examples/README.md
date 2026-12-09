# Examples

Small, runnable demonstrations of the library. They use only the crates in this
workspace.

```
cargo run --example fragment -p stack-ip
cargo run --example handshake -p stack-tcp
cargo run --example dns -p stack-app
cargo run --example demo -p stack-sim
```

* `fragment` fragments a 4 KiB ICMP packet at a 600-byte MTU, reassembles the
  fragments in reverse order and verifies the resulting packet.
* `handshake` drives a real TCP endpoint handshake and payload exchange with no
  network stack behind it.
* `dns` answers a query with the authoritative zone server and feeds the
  response into the resolver cache.
* `demo` runs the full deterministic simulation headlessly and prints its real
  metrics and trace hash.

For the interactive workbench run `cargo run --release -p stack-studio`.
