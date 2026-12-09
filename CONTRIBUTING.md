# Contributing

Stack is a soundness-first project. Contributions are welcome if they preserve
the following invariants.

## Hard invariants

1. **No external crates.** `[dependencies]` must remain empty in every crate.
2. **No panics on malformed input.** Parsers return `Result`. Avoid slicing,
   `unwrap`, `expect`, `panic!` and unchecked arithmetic on attacker-controlled
   lengths. Tests use a 1,000-input malformed sweep.
3. **Bounded memory.** Every queue, buffer, cache, trace and reassembly has a
   documented cap. Never let a remote peer grow memory without bound.
4. **Determinism.** Protocol and simulator code must not read the wall clock or
   thread randomness. Randomness is injected as a seeded PRNG.
5. **No fabricated results.** Benchmarks are measured. Congestion plots come
   from actual simulator samples. Lossy test outcomes are asserted, not
   described.
6. **No CI/CD.** Do not add `.github/workflows`.

## Commits

Keep the build green. Each commit should be a vertical slice with its tests.
Run `cargo test` and `cargo build --release` before committing.

## Style

* Rust stable, edition 2021, `rustfmt`.
* Public items documented; wire formats explained in `docs/PROTOCOLS.md`.
* Errors are typed enums; no stringly error paths in protocol code.
* Integers coming off the wire use `u32`/`u16`/`u8` and explicit conversions.
