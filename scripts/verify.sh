#!/bin/sh
# Local acceptance script. There is no CI; run this before a release.
set -eu
cd "$(dirname "$0")/.."

echo "== no CI workflows =="
if [ -d .github/workflows ]; then
  echo "unexpected .github/workflows" >&2
  exit 1
fi

echo "== formatting =="
cargo fmt --check

echo "== release build =="
cargo build --release

echo "== debug tests =="
cargo test

echo "== release tests =="
cargo test --release

echo "== acceptance tests =="
cargo test -p stack-acceptance

echo "== examples =="
cargo build --examples

echo "== dependency audit (std only) =="
deps=$(cargo tree -e normal --workspace --prefix none | awk '{print $1}' | sort -u)
echo "$deps" | while read -r dep; do
  case "$dep" in
    ""|stack-*) ;;
    *) echo "unexpected external crate: $dep" >&2; exit 1 ;;
  esac
done

echo "== parser fuzz (10k) =="
FUZZ_ITERS=10000 cargo run --release -q -p stack-fuzz

echo "verify: ok"
