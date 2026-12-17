#!/usr/bin/env bash
# Passkey PRF spike, end to end: a fresh virtual-authenticator run in headless
# Chromium, then the Rust custody tests against the PRF outputs it produced.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:-$(mktemp -d)/prf.json}"

[ -d "$here/node_modules/playwright-core" ] || npm install --prefix "$here" --no-audit --no-fund
node "$here/driver.mjs" --out "$out"
PRF_FIXTURE="$out" cargo test --manifest-path "$here/custody/Cargo.toml"
