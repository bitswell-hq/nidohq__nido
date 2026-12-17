#!/usr/bin/env bash
# Read-only health check for the encrypted inbox work on this Mac.
#
# Prints one line per check:
#   PASS     ready
#   FIX      fixable without a person: the exact command follows
#   MANUAL   needs Willem (a licence click, an SDK download, a sign-in)
#
# Lines tagged [kit] are what the morning kit (gateway Worker, relay, CLI,
# rehearsal) needs. The script installs nothing. It exits non-zero only when
# a [kit] check is not PASS; app-only gaps (iOS runtime, Android SDK) are
# reported but do not fail it.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_DIR="$ROOT/infra/inbox-gateway"
kit_failures=0
pass=0
fix=0
manual=0

line() { # status tag name detail
  local status="$1" tag="$2" name="$3" detail="${4:-}"
  case "$status" in
    PASS) pass=$((pass + 1)) ;;
    FIX) fix=$((fix + 1)) ;;
    MANUAL) manual=$((manual + 1)) ;;
  esac
  if [[ "$tag" == kit && "$status" != PASS ]]; then
    kit_failures=$((kit_failures + 1))
  fi
  local label=""
  [[ "$tag" == kit ]] && label=" [kit]"
  printf '%-7s %s%s' "$status" "$name" "$label"
  [[ -n "$detail" ]] && printf ' -- %s' "$detail"
  printf '\n'
}

have() { command -v "$1" >/dev/null 2>&1; }

echo "== Rust"
if have rustup && have cargo; then
  line PASS kit "rustup + cargo" "$(cd "$ROOT" && rustc --version 2>/dev/null)"
  installed="$(cd "$ROOT" && rustup target list --installed 2>/dev/null)"
  if grep -qx wasm32-unknown-unknown <<<"$installed"; then
    line PASS kit "target wasm32-unknown-unknown (gateway wasm)"
  else
    line FIX kit "target wasm32-unknown-unknown (gateway wasm)" "(cd $ROOT && rustup target add wasm32-unknown-unknown)"
  fi
  for t in aarch64-apple-ios-sim aarch64-apple-ios aarch64-linux-android x86_64-linux-android; do
    if grep -qx "$t" <<<"$installed"; then
      line PASS app "target $t"
    else
      line FIX app "target $t" "(cd $ROOT && rustup target add $t)"
    fi
  done
else
  line MANUAL kit "rustup + cargo" "install rustup from https://rustup.rs"
fi
if have cargo-ndk; then line PASS app "cargo-ndk"; else line FIX app "cargo-ndk" "cargo install cargo-ndk --locked"; fi
if have uniffi-bindgen; then line PASS app "uniffi-bindgen"; else line FIX app "uniffi-bindgen" "pinned with the ffi crate when it lands (cargo run -p ...-ffi --bin uniffi-bindgen)"; fi

echo "== Node and the gateway Worker"
if have node; then
  major="$(node -p 'process.versions.node.split(".")[0]')"
  if ((major >= 20)); then line PASS kit "node $(node --version)"; else line MANUAL kit "node $(node --version)" "need Node 20 or newer"; fi
else
  line MANUAL kit "node" "install Node 20 or newer"
fi
if [[ -x "$GATEWAY_DIR/node_modules/.bin/wrangler" ]]; then
  line PASS kit "wrangler (repo-local)" "$("$GATEWAY_DIR/node_modules/.bin/wrangler" --version 2>/dev/null | tail -1)"
elif [[ -f "$GATEWAY_DIR/package.json" ]]; then
  line FIX kit "wrangler (repo-local)" "npm ci --prefix $GATEWAY_DIR"
else
  line FIX kit "wrangler (repo-local)" "infra/inbox-gateway not present on this branch yet"
fi
if [[ -f "$HOME/.wrangler/config/default.toml" || -f "$HOME/Library/Preferences/.wrangler/config/default.toml" || -n "${CLOUDFLARE_API_TOKEN:-}" ]]; then
  line PASS morning "Cloudflare credentials present (wrangler login or CLOUDFLARE_API_TOKEN)"
else
  line MANUAL morning "Cloudflare credentials" "export CLOUDFLARE_API_TOKEN=<zone-scoped token> before the 08:00 deploy (MORNING.md step 1)"
fi

echo "== GitHub, Stellar, network"
if have gh && GH_CONFIG_DIR="$HOME/.config/bitswell/gh" gh auth status 2>&1 | grep -q 'bitswell'; then
  line PASS run "gh signed in as bitswell (GH_CONFIG_DIR=~/.config/bitswell/gh)"
else
  line MANUAL run "gh signed in as bitswell" "GH_CONFIG_DIR=~/.config/bitswell/gh gh auth login"
fi
if have stellar; then line PASS run "stellar CLI $(stellar --version 2>/dev/null | head -1 | awk '{print $2}')"; else line MANUAL run "stellar CLI" "cargo install --locked stellar-cli"; fi
if have tailscale && tailscale status >/dev/null 2>&1; then line PASS run "tailscale up"; else line MANUAL run "tailscale" "tailscale up"; fi
if [[ -d "/Applications/Google Chrome.app" ]]; then
  line PASS run "Chrome (virtual authenticator tests)"
elif compgen -G "$HOME/Library/Caches/ms-playwright/chromium-*" >/dev/null; then
  line PASS run "Chromium from Playwright (virtual authenticator tests)"
else
  line MANUAL run "Chrome" "install Google Chrome, or npx playwright install chromium"
fi

echo "== Apps (not needed by the morning kit)"
if xcodebuild -version >/dev/null 2>&1 && [[ "$(xcode-select -p 2>/dev/null)" == *Xcode*.app* ]]; then
  line PASS app "Xcode $(xcodebuild -version | head -1 | awk '{print $2}')"
else
  line MANUAL app "Xcode" "sudo xcode-select -s /Applications/Xcode.app && sudo xcodebuild -license accept"
fi
if xcrun simctl list runtimes 2>/dev/null | grep -q '^iOS '; then
  line PASS app "iOS simulator runtime"
else
  line MANUAL app "iOS simulator runtime" "Xcode > Settings > Components > iOS (large download)"
fi
if /usr/libexec/java_home >/dev/null 2>&1 || { have java && java -version >/dev/null 2>&1; }; then
  line PASS app "JDK"
else
  line MANUAL app "JDK 17+" "use Android Studio's bundled JDK or brew install --cask temurin"
fi
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
if [[ -x "$sdk/platform-tools/adb" ]]; then line PASS app "Android SDK ($sdk)"; else line MANUAL app "Android SDK" "Android Studio > SDK Manager; export ANDROID_HOME"; fi
if compgen -G "$sdk/ndk/*" >/dev/null; then line PASS app "Android NDK"; else line MANUAL app "Android NDK" "SDK Manager > NDK (large download)"; fi
if [[ -x "$sdk/emulator/emulator" ]] && "$sdk/emulator/emulator" -list-avds 2>/dev/null | grep -q .; then
  line PASS app "Android emulator + AVD"
else
  line MANUAL app "Android emulator + AVD" "SDK Manager > Emulator + an arm64 system image; create one AVD"
fi

echo "== Disk and power"
free_gb="$(df -g "$ROOT" | awk 'NR==2 {print $4}')"
if ((free_gb >= 30)); then line PASS kit "disk: ${free_gb} GB free"; else line MANUAL kit "disk: ${free_gb} GB free" "free at least 30 GB"; fi
if pmset -g 2>/dev/null | grep -Eq '^ *sleep +0|sleep prevented'; then
  line PASS run "Mac set not to sleep"
else
  line MANUAL run "Mac sleep" "caffeinate -dimsu & (or System Settings > Battery > Options)"
fi

echo
echo "summary: $pass PASS, $fix FIX, $manual MANUAL; $kit_failures [kit] check(s) not PASS"
((kit_failures == 0))
