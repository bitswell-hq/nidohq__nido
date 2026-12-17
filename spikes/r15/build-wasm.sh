#!/usr/bin/env bash
# Build the verifier contract's wasm variants and print their sizes.
#
#   full      every entry point (Poseidon2, SHA-256, wide trace), stable (the tests use it)
#   sha       SHA-256 entry point only, stable toolchain
#   sha-min   SHA-256 only, nightly build-std with immediate-abort panics
#
# Each is run through `wasm-opt -Oz`. Output lands in $CARGO_TARGET_DIR (or
# ./target) under wasm32v1-none/<variant>/.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
target="${CARGO_TARGET_DIR:-$here/target}"
nightly="${R15_NIGHTLY:-nightly-2026-09-17}"
opt=(wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-mutable-globals)

build() {
  local variant="$1"
  shift
  local dir="$target/variants/$variant"
  (cd "$here" && CARGO_TARGET_DIR="$dir" "$@" -p r15-stark-verifier --release --target wasm32v1-none)
  mkdir -p "$target/wasm32v1-none/$variant"
  "${opt[@]}" "$dir/wasm32v1-none/release/r15_stark_verifier.wasm" \
    -o "$target/wasm32v1-none/$variant/r15_stark_verifier.wasm"
  printf '%-8s %7d bytes (limit 131072)\n' "$variant" \
    "$(wc -c < "$target/wasm32v1-none/$variant/r15_stark_verifier.wasm")"
}

build full cargo build
build sha cargo build --no-default-features
build sha-min env RUSTUP_TOOLCHAIN="$nightly" \
  RUSTFLAGS="-Zunstable-options -Cpanic=immediate-abort -Zfmt-debug=none -Zlocation-detail=none" \
  cargo build --no-default-features -Zbuild-std=core,alloc
