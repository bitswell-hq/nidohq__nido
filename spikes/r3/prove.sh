#!/usr/bin/env bash
# Stock IMAP clients read one sealed message through the bridge on loopback:
# Python's imaplib and curl. Uses the test-stand-in root key.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
port="${PORT:-11143}"
export NIDO_BRIDGE_PASSWORD="prove-$(date +%s)"
user="quiet-otter-42@mail.nido.fyi"

cargo build --quiet --manifest-path "$here/Cargo.toml" --features test-stand-ins
"$here/target/debug/nido-imap-bridge" --demo "$here/fixtures/hello.eml" --port "$port" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done

echo "== python3 imaplib"
python3 -I - "$port" "$user" "$NIDO_BRIDGE_PASSWORD" <<'PY'
import email, imaplib, sys
port, user, password = int(sys.argv[1]), sys.argv[2], sys.argv[3]
m = imaplib.IMAP4("127.0.0.1", port)
m.login(user, password)
typ, data = m.select("INBOX", readonly=True)
print("select:", typ, data)
typ, data = m.uid("SEARCH", None, "ALL")
print("uids:", data)
typ, data = m.uid("FETCH", data[0].split()[0], "(RFC822)")
msg = email.message_from_bytes(data[0][1])
print("subject:", msg["Subject"])
print("body:", msg.get_payload().strip().splitlines()[0])
assert msg["Subject"] == "Welcome to Demo Notes"
m.logout()
PY

echo "== curl"
body="$(curl -sS --user "$user:$NIDO_BRIDGE_PASSWORD" "imap://127.0.0.1:$port/INBOX;UID=1")"
printf '%s\n' "$body" | grep -m1 '^Subject:'
printf '%s\n' "$body" | grep -q '^Subject: Welcome to Demo Notes' && echo "curl read the message"
