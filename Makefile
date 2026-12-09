.PHONY: build test test-release check acceptance fuzz bench examples studio ui-test verify coverage clean

build:
	cargo build --release

test:
	cargo test

test-release:
	cargo test --release

check:
	cargo check --all-targets

acceptance:
	cargo test -p stack-acceptance

fuzz:
	FUZZ_ITERS=100000 cargo run --release -p stack-fuzz

bench:
	cargo run --release -p stack-bench

examples:
	cargo build --examples

studio:
	cargo run --release -p stack-studio

ui-test:
	cd tests/ui && npm test

verify:
	./scripts/verify.sh

coverage:
	./scripts/coverage.sh

clean:
	cargo clean
