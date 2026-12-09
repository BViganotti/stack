#!/bin/sh
# LLVM line coverage using the Rust toolchain's llvm-profdata/llvm-cov.
# Development-only: requires Python 3 to parse cargo's JSON artifact stream.
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
SYSROOT=$(rustc --print sysroot)
HOST=$(rustc -vV | sed -n 's/host: //p')
PROFDATA="$SYSROOT/lib/rustlib/$HOST/bin/llvm-profdata"
LLVMCOV="$SYSROOT/lib/rustlib/$HOST/bin/llvm-cov"

rm -rf target/coverage
mkdir -p target/coverage
RUSTFLAGS="-C instrument-coverage" \
LLVM_PROFILE_FILE="$ROOT/target/coverage/%p-%m.profraw" \
    cargo test --workspace --no-fail-fast

"$PROFDATA" merge -sparse target/coverage/*.profraw -o target/coverage/merged.profdata

RUSTFLAGS="-C instrument-coverage" \
    cargo test --workspace --no-run --message-format=json > target/coverage/artifacts.json

python3 - <<'PY'
import json
objects = set()
for line in open("target/coverage/artifacts.json"):
    try:
        artifact = json.loads(line)
    except json.JSONDecodeError:
        continue
    if artifact.get("executable") and artifact.get("profile", {}).get("test"):
        objects.add(artifact["executable"])
with open("target/coverage/objects.txt", "w") as handle:
    handle.write("\n".join(sorted(objects)))
print(f"coverage objects: {len(objects)}")
PY

set -- --instr-profile=target/coverage/merged.profdata \
    --ignore-filename-regex='tests/acceptance|crates/.*/examples|fuzz/|bench/|target/'
while IFS= read -r object; do
    set -- "$@" --object="$object"
done < target/coverage/objects.txt
"$LLVMCOV" report "$@"
