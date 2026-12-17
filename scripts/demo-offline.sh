#!/usr/bin/env bash
# The backup demo: the whole alias inbox flow on this Mac with no network.
# The gateway is the Rust relay in gateway mode (the same sealing code the
# Worker runs, compiled natively), so nothing depends on Cloudflare, Wi-Fi or
# wrangler. Pass --pause to step through it in the room.
exec "$(dirname "${BASH_SOURCE[0]}")/inbox-demo.sh" --offline "$@"
