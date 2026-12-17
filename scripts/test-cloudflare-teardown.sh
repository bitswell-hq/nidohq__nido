#!/usr/bin/env bash
# The fenced Cloudflare deploy and its teardown, against a local mock of
# Cloudflare's API started from a fixture zone (scripts/testdata). No call
# leaves this machine.
#
# Passes when: the snapshot sees every record (across pages); enabling mail
# and adding alias rules only adds records under the mail subdomain; the
# diff passes; teardown removes every rule, record and the Worker and leaves
# the zone exactly as snapshotted, without touching a pre-existing record; a
# changed record makes the diff fail; and the fence refuses calls outside it.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/nido-cf-test.XXXXXX")"
pids=()
stop_mocks() {
  local pid
  for pid in "${pids[@]:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
  done
  return 0
}
trap stop_mocks EXIT

fail() {
  echo "FAIL  $*" >&2
  exit 1
}
ok() { echo "ok    $*"; }

start_mock() { # name [zone-file] -> sets MOCK_STATE, CF_API_BASE
  local name="$1" zone="${2:-$here/testdata/cloudflare-zone.json}" port
  port="$(node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')"
  MOCK_STATE="$work/$name-state.json"
  node "$here/lib/mock-cloudflare.mjs" --zone-file "$zone" \
    --state "$MOCK_STATE" --port "$port" --zone-id "$CF_ZONE_ID" --account-id "$CF_ACCOUNT_ID" \
    >"$work/$name.log" 2>&1 &
  pids+=("$!")
  export CF_API_BASE="http://127.0.0.1:$port/client/v4"
  for _ in $(seq 1 50); do
    curl -fsS "http://127.0.0.1:$port/__mock/state" >/dev/null 2>&1 && return
    sleep 0.1
  done
  fail "mock did not start"
}
mock() { curl -fsS "${CF_API_BASE%/client/v4}/__mock/state"; }

export CLOUDFLARE_API_TOKEN="mock-token-not-a-secret"
export CF_ZONE_ID="0123456789abcdef0123456789abcdef"
export CF_ACCOUNT_ID="fedcba9876543210fedcba9876543210"
export MAIL_SUBDOMAIN="mail.nido.fyi"
export WORKER_NAME="nido-inbox-gateway"
fixture_count="$(jq length "$here/testdata/cloudflare-zone.json")"

# ---- the morning, against the mock ----
start_mock main
"$here/cloudflare-mail.sh" verify-token >/dev/null || fail "token check"
ok "token verifies"

"$here/cloudflare-dns.sh" snapshot "$work/before.json" >/dev/null
[[ "$(jq length "$work/before.json")" == "$fixture_count" ]] || fail "snapshot missed records across pages"
ok "snapshot holds all $fixture_count records (more than one page)"

"$here/cloudflare-mail.sh" enable >/dev/null
"$here/cloudflare-mail.sh" route-add quiet-otter-42@mail.nido.fyi >/dev/null
"$here/cloudflare-mail.sh" route-add brave-koala-17@mail.nido.fyi >/dev/null
if "$here/cloudflare-mail.sh" route-add someone@nido.fyi >/dev/null 2>&1; then
  fail "a rule for an address outside the mail subdomain was accepted"
fi
curl -fsS -X PUT -H "Authorization: Bearer x" "$CF_API_BASE/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME" >/dev/null
[[ "$("$here/cloudflare-mail.sh" route-list | wc -l | tr -d ' ')" == 2 ]] || fail "route-list"
ok "mail enabled, two alias rules, Worker deployed (mock)"

diff_out="$("$here/cloudflare-dns.sh" diff "$work/before.json")" || fail "diff after deploy: $diff_out"
[[ "$(grep -c '^added' <<<"$diff_out")" == 4 ]] || fail "expected 4 added records: $diff_out"
ok "dns diff passes: only additions under $MAIL_SUBDOMAIN"

"$here/cloudflare-teardown.sh" "$work/before.json" --dry-run >"$work/dry.txt"
[[ "$(mock | jq '.rules | length')" == 2 ]] || fail "dry run changed something"
ok "teardown --dry-run plans $(grep -c '^would' "$work/dry.txt") steps and changes nothing"

"$here/cloudflare-teardown.sh" "$work/before.json" >"$work/teardown.txt" || fail "teardown: $(cat "$work/teardown.txt")"
state="$(mock)"
[[ "$(jq '.rules | length' <<<"$state")" == 0 ]] || fail "rules left"
[[ "$(jq '.workers | length' <<<"$state")" == 0 ]] || fail "Worker left"
[[ "$(jq '.email_routing | length' <<<"$state")" == 0 ]] || fail "Email Routing still on"
[[ "$(jq '.violations | length' <<<"$state")" == 0 ]] || fail "touched pre-existing records: $(jq -c .violations <<<"$state")"
[[ "$(jq -S '[.dns_records[] | {id, type, name, content, ttl, proxied, priority}] | sort_by(.name, .type, .content)' <<<"$state")" == "$(jq -S . "$work/before.json")" ]] ||
  fail "zone differs from the snapshot"
ok "teardown leaves the zone exactly as snapshotted; no pre-existing record touched"

# ---- a changed record fails the diff ----
start_mock bad
"$here/cloudflare-dns.sh" snapshot "$work/bad-before.json" >/dev/null
victim="$(jq -r '.[] | select(.name == "www.nido.fyi") | .id' "$work/bad-before.json")"
curl -fsS -X PATCH -H "Authorization: Bearer x" -H 'content-type: application/json' \
  --data '{"content":"evil.example"}' "$CF_API_BASE/zones/$CF_ZONE_ID/dns_records/$victim" >/dev/null
if "$here/cloudflare-dns.sh" diff "$work/bad-before.json" >"$work/bad-diff.txt" 2>&1; then
  fail "diff passed although www.nido.fyi changed"
fi
grep -q '^CHANGED  CNAME www.nido.fyi' "$work/bad-diff.txt" || fail "diff did not name the change"
ok "a changed existing record fails the diff and is named"

# ---- onboarding that adds apex records is caught and rolled back ----
start_mock apex
"$here/cloudflare-dns.sh" snapshot "$work/apex-before.json" >/dev/null
"$here/cloudflare-mail.sh" enable >/dev/null
# What the dashboard's zone onboarding would do: Email Routing at the apex.
curl -fsS -X POST -H "Authorization: Bearer x" -H 'content-type: application/json'   --data '{"name":"nido.fyi"}' "$CF_API_BASE/zones/$CF_ZONE_ID/email/routing/dns" >/dev/null
if "$here/cloudflare-dns.sh" diff "$work/apex-before.json" >"$work/apex-diff.txt" 2>&1; then
  fail "diff passed although records were added at the apex"
fi
grep -q '^OUTSIDE  MX nido.fyi' "$work/apex-diff.txt" || fail "diff did not flag the apex MX"
"$here/cloudflare-teardown.sh" "$work/apex-before.json" >"$work/apex-teardown.txt" ||
  fail "teardown after apex records: $(cat "$work/apex-teardown.txt")"
[[ "$(mock | jq '.violations | length')" == 0 ]] || fail "apex rollback touched pre-existing records"
ok "Email Routing records added at the apex fail the diff and are rolled back by teardown"

# ---- Email Routing already serving the apex: left on, apex untouched ----
jq '. + [
  {id: "aaaa0000000000000000000000000001", type: "MX", name: "nido.fyi", content: "route1.mx.cloudflare.net", ttl: 1, proxied: false, priority: 13},
  {id: "aaaa0000000000000000000000000002", type: "MX", name: "nido.fyi", content: "route2.mx.cloudflare.net", ttl: 1, proxied: false, priority: 86}
]' "$here/testdata/cloudflare-zone.json" >"$work/zone-apex-mail.json"
start_mock apexmail "$work/zone-apex-mail.json"
"$here/cloudflare-dns.sh" snapshot "$work/apexmail-before.json" >/dev/null
"$here/cloudflare-mail.sh" enable >/dev/null
"$here/cloudflare-mail.sh" route-add quiet-otter-42@mail.nido.fyi >/dev/null
"$here/cloudflare-teardown.sh" "$work/apexmail-before.json" >"$work/apexmail-teardown.txt" ||
  fail "teardown with apex mail: $(cat "$work/apexmail-teardown.txt")"
grep -q '^skip:  Email Routing off' "$work/apexmail-teardown.txt" || fail "teardown turned Email Routing off although it served the apex"
state="$(mock)"
[[ "$(jq '.violations | length' <<<"$state")" == 0 ]] || fail "apex mail records touched: $(jq -c .violations <<<"$state")"
[[ "$(jq '.rules | length' <<<"$state")" == 0 ]] || fail "rules left with apex mail"
ok "with Email Routing already serving the apex, teardown leaves it on and its records alone"

# ---- the fence ----
fence() { bash -c "source '$here/lib/cloudflare.sh'; cf $1 '$2'" >/dev/null 2>&1; }
fence DELETE "zones/$CF_ZONE_ID" && fail "fence allowed deleting the zone"
fence PUT "zones/$CF_ZONE_ID/email/routing/rules/catch_all" && fail "fence allowed the zone catch-all"
fence DELETE "accounts/$CF_ACCOUNT_ID/workers/scripts/nido-proxy" && fail "fence allowed deleting another Worker"
fence PATCH "zones/$CF_ZONE_ID/dns_records/$victim" && fail "fence allowed changing a record"
fence GET "zones/ffffffffffffffffffffffffffffffff/dns_records" && fail "fence allowed another zone"
ok "the fence refuses zone deletion, the zone catch-all, other Workers, record changes, other zones"

echo "cloudflare teardown test passed"
rm -rf "$work"
