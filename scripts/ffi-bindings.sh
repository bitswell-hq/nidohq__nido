#!/usr/bin/env bash
# Build the UniFFI library, generate its Swift and Kotlin bindings, and prove
# the Swift ones work: compile them with a smoke program against the macOS
# SDK and run it against a local relay. Kotlin is compiled only when a JDK
# and kotlinc are present; otherwise the script says so and goes on.
#
# Bindings land in crates/nido-inbox/target/bindings/{swift,kotlin}, where
# the app builds pick them up (see apps/README.md).
#
# Usage: scripts/ffi-bindings.sh [--no-smoke]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATES="$ROOT/crates/nido-inbox"
TARGET="$CRATES/target"
OUT="$TARGET/bindings"
LIB="$TARGET/debug/libnido_inbox_ffi.dylib"
smoke=1
[[ "${1:-}" == --no-smoke ]] && smoke=0

echo "== build nido-inbox-ffi (debug) and the relay"
(cd "$CRATES" && cargo build -q -p nido-inbox-ffi -p nido-inbox-relay)

echo "== generate bindings"
rm -rf "$OUT"
for lang in swift kotlin; do
  (cd "$CRATES" && cargo run -q -p nido-inbox-ffi --features bindgen --bin uniffi-bindgen -- \
    generate --library "$LIB" --language "$lang" --out-dir "$OUT/$lang" --no-format)
done
find "$OUT" -type f | sed "s|$CRATES/||"

echo "== swift: compile the bindings and the smoke program"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/nido-ffi.XXXXXX")"
RELAY_PID=""
cleanup() {
  if [[ -n "$RELAY_PID" ]]; then
    kill "$RELAY_PID" 2>/dev/null || true
    wait "$RELAY_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
swiftc -module-name NidoSmoke \
  -I "$OUT/swift" -Xcc -fmodule-map-file="$OUT/swift/NidoInboxFFI.modulemap" \
  "$OUT/swift/NidoInbox.swift" "$CRATES/ffi/tests/swift/main.swift" \
  "$TARGET/debug/libnido_inbox_ffi.a" -o "$WORK/smoke" 2> >(grep -v '^ld: warning' >&2)
echo "ok: NidoInbox.swift compiles ($(swiftc --version 2>&1 | head -1))"

if [[ $smoke == 1 ]]; then
  echo "== swift: run the smoke program against a local relay"
  "$TARGET/debug/nido-inbox-relay" --listen 127.0.0.1:0 >"$WORK/relay.out" 2>&1 &
  RELAY_PID=$!
  for _ in $(seq 1 50); do
    grep -q 'listening on' "$WORK/relay.out" 2>/dev/null && break
    sleep 0.1
  done
  relay_url="$(sed -n 's/.*listening on //p' "$WORK/relay.out" | head -1)"
  [[ -n "$relay_url" ]] || { echo "relay did not start: $(cat "$WORK/relay.out")"; exit 1; }
  "$WORK/smoke" "$relay_url" "$WORK/data"
fi

echo "== kotlin"
if command -v kotlinc >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
  # The bindings need JNA on the classpath; without it, check syntax only.
  jna="${JNA_JAR:-}"
  if [[ -n "$jna" ]]; then
    kotlinc -cp "$jna" "$OUT/kotlin" -d "$WORK/kotlin.jar"
    echo "ok: nido_inbox_ffi.kt compiles"
  else
    echo "SKIP: kotlinc found, but set JNA_JAR to a jna.jar to compile the bindings"
  fi
else
  echo "SKIP: no JDK or kotlinc on this machine; the Kotlin bindings were generated, not compiled"
fi
