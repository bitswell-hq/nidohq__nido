#!/usr/bin/env bash
# Build the Android shell: the Rust core cross-compiled with cargo-ndk into
# apps/android/app/src/main/jniLibs, its Kotlin bindings into the app's
# generated sources, then the APK with Gradle.
#
# With --run it installs the APK on a running emulator (or device), starts it
# with the given intent extras, and saves a screenshot and logcat to the
# artifacts directory.
#
#   scripts/build-android.sh
#   scripts/build-android.sh --run [-- <am start extras>]
#     e.g. scripts/build-android.sh --run -- --es relay http://10.0.2.2:8790 --ez printCard true
#
# Needs, none of which this script installs:
#   ANDROID_HOME pointing at an SDK with platform 35 and an NDK (ANDROID_NDK_HOME
#   or the newest $ANDROID_HOME/ndk/*), a JDK 17+, Gradle 8.9+ (or a wrapper
#   in apps/android), and cargo-ndk (cargo install cargo-ndk) with the rustup
#   targets aarch64-linux-android and x86_64-linux-android.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATES="$ROOT/crates/nido-inbox"
APP="$ROOT/apps/android"
ARTIFACTS="${NIDO_ARTIFACTS:-$CRATES/target/android/artifacts}"
run=0
extras=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --run) run=1 ;;
    --) shift; extras=("$@"); break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

missing=()
[[ -n "${ANDROID_HOME:-}" && -d "${ANDROID_HOME:-/nonexistent}" ]] || missing+=("ANDROID_HOME (the Android SDK)")
if [[ -z "${ANDROID_NDK_HOME:-}" && -n "${ANDROID_HOME:-}" ]]; then
  ANDROID_NDK_HOME="$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -1)"
  export ANDROID_NDK_HOME
fi
[[ -n "${ANDROID_NDK_HOME:-}" ]] || missing+=("an NDK (sdkmanager 'ndk;27.2.12479018')")
java -version >/dev/null 2>&1 || missing+=("a JDK 17+")
cargo ndk --version >/dev/null 2>&1 || missing+=("cargo-ndk (cargo install cargo-ndk)")
for t in aarch64-linux-android x86_64-linux-android; do
  rustup target list --installed | grep -qx "$t" || missing+=("rustup target add $t")
done
if [[ -x "$APP/gradlew" ]]; then gradle=("$APP/gradlew"); else gradle=(gradle); fi
"${gradle[@]}" --version >/dev/null 2>&1 || missing+=("Gradle 8.9+ (or run 'gradle wrapper' in apps/android once)")
if [[ ${#missing[@]} -gt 0 ]]; then
  echo "cannot build the Android app yet; missing:"
  printf '  - %s\n' "${missing[@]}"
  exit 1
fi

echo "== Rust core for Android (arm64-v8a, x86_64)"
(cd "$CRATES" && cargo ndk -t arm64-v8a -t x86_64 -o "$APP/app/src/main/jniLibs" \
  build -p nido-inbox-ffi --features test-stand-ins)

echo "== Kotlin bindings"
(cd "$CRATES" &&
  cargo build -q -p nido-inbox-ffi --features test-stand-ins &&
  cargo run -q -p nido-inbox-ffi --features bindgen --bin uniffi-bindgen -- generate \
    --library "$CRATES/target/debug/libnido_inbox_ffi.dylib" --language kotlin \
    --out-dir "$APP/app/build/generated/uniffi" --no-format)

echo "== APK"
(cd "$APP" && "${gradle[@]}" --quiet :app:assembleDebug)
apk="$APP/app/build/outputs/apk/debug/app-debug.apk"
echo "built $apk"

[[ $run == 1 ]] || exit 0

echo "== run on the emulator"
adb="$ANDROID_HOME/platform-tools/adb"
"$adb" wait-for-device
"$adb" install -r "$apk" >/dev/null
mkdir -p "$ARTIFACTS"
stamp="$(date +%Y%m%dT%H%M%S)"
"$adb" logcat -c
"$adb" shell am start -S -n fyi.nido.inbox/fyi.nido.app.MainActivity "${extras[@]}" >/dev/null
sleep "${NIDO_ANDROID_WAIT:-8}"
"$adb" logcat -d -s nido >"$ARTIFACTS/android-$stamp.log"
"$adb" exec-out screencap -p >"$ARTIFACTS/android-$stamp.png"
echo "log:        $ARTIFACTS/android-$stamp.log"
echo "screenshot: $ARTIFACTS/android-$stamp.png"
