#!/usr/bin/env bash
# Build the iOS shell for the simulator, with no Xcode project: the Rust core
# cross-compiled for aarch64-apple-ios-sim, its Swift bindings, and the
# SwiftUI sources in apps/ios/NidoInbox linked into NidoInbox.app.
#
# With --run (and an iOS simulator runtime installed) it also boots a
# simulator, installs the app, launches it with the given launch arguments,
# and saves a screenshot and the console log to the artifacts directory.
#
#   scripts/build-ios.sh                         # build only
#   scripts/build-ios.sh --run [-- <launch args>]
#     e.g. scripts/build-ios.sh --run -- -relay http://127.0.0.1:8790 -printCard 1
#
# The build carries the test-stand-ins (labelled test key for aliases); the
# app shows its TEST KEY banner. Needs: Xcode with the iOS SDK, rustup target
# aarch64-apple-ios-sim. Running needs an iOS simulator runtime as well.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATES="$ROOT/crates/nido-inbox"
TARGET="$CRATES/target"
OUT="$TARGET/ios"
APP="$OUT/NidoInbox.app"
ARTIFACTS="${NIDO_ARTIFACTS:-$OUT/artifacts}"
run=0
launch_args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --run) run=1 ;;
    --) shift; launch_args=("$@"); break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

rustup target list --installed | grep -qx aarch64-apple-ios-sim ||
  { echo "missing Rust target: rustup target add aarch64-apple-ios-sim" >&2; exit 1; }
xcrun --sdk iphonesimulator --show-sdk-path >/dev/null ||
  { echo "missing the iOS simulator SDK: install Xcode" >&2; exit 1; }

echo "== Rust core for the simulator, and bindings"
(cd "$CRATES" &&
  cargo build -q -p nido-inbox-ffi --features test-stand-ins &&
  cargo build -q -p nido-inbox-ffi --features test-stand-ins --target aarch64-apple-ios-sim &&
  rm -rf "$OUT/bindings" &&
  cargo run -q -p nido-inbox-ffi --features bindgen --bin uniffi-bindgen -- generate \
    --library "$TARGET/debug/libnido_inbox_ffi.dylib" --language swift \
    --out-dir "$OUT/bindings" --no-format)

echo "== NidoInbox.app"
rm -rf "$APP"
mkdir -p "$APP"
xcrun -sdk iphonesimulator swiftc \
  -target arm64-apple-ios17.0-simulator -swift-version 5 -Onone -g \
  -module-name NidoInbox -parse-as-library \
  -I "$OUT/bindings" -Xcc -fmodule-map-file="$OUT/bindings/NidoInboxFFI.modulemap" \
  "$OUT/bindings/NidoInbox.swift" "$ROOT"/apps/ios/NidoInbox/*.swift \
  "$TARGET/aarch64-apple-ios-sim/debug/libnido_inbox_ffi.a" \
  -o "$APP/NidoInbox" 2> >(grep -v '^ld: warning' >&2)
cp "$ROOT/apps/ios/NidoInbox/Info.plist" "$APP/Info.plist"
codesign --force --sign - "$APP" >/dev/null 2>&1
echo "built $APP ($(vtool -show-build "$APP/NidoInbox" | awk '/platform/ {print $2}'))"

[[ $run == 1 ]] || exit 0

echo "== run in a simulator"
if ! xcrun simctl list runtimes | grep -q '^iOS'; then
  echo "SKIP: no iOS simulator runtime installed (Xcode > Settings > Components)."
  exit 0
fi
device="$(xcrun simctl list devices available | awk -F '[()]' '/iPhone/ {print $2; exit}')"
[[ -n "$device" ]] || { echo "no available iPhone simulator" >&2; exit 1; }
xcrun simctl boot "$device" 2>/dev/null || true
xcrun simctl bootstatus "$device" -b >/dev/null
xcrun simctl install "$device" "$APP"
mkdir -p "$ARTIFACTS"
stamp="$(date +%Y%m%dT%H%M%S)"
xcrun simctl launch --console-pty --terminate-running-process "$device" fyi.nido.inbox \
  "${launch_args[@]}" >"$ARTIFACTS/ios-$stamp.log" 2>&1 &
console=$!
sleep "${NIDO_IOS_WAIT:-8}"
xcrun simctl io "$device" screenshot "$ARTIFACTS/ios-$stamp.png" >/dev/null
kill "$console" 2>/dev/null || true
echo "log:        $ARTIFACTS/ios-$stamp.log"
echo "screenshot: $ARTIFACTS/ios-$stamp.png"
