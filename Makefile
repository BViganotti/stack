.PHONY: build test test-release fmt check bench fuzz studio clean

build:
	cargo build --release

test:
	cargo test

test-release:
	cargo test --release

check:
	cargo check --all-targets

bench:
	cargo run --release -p stack-bench

fuzz:
	cargo run --release -p stack-fuzz

studio:
	cargo run --release -p stack-studio

clean:
	cargo clean
