#!/usr/bin/env bash
# Remove everything the inbox deploy added to Cloudflare, in one command:
#
#   scripts/cloudflare-teardown.sh SNAPSHOT [--dry-run]
#
# SNAPSHOT is the DNS snapshot taken before the deploy
# (scripts/cloudflare-dns.sh snapshot). In order, it:
#   1. deletes every Email Routing rule that delivers to WORKER_NAME;
#   2. turns Email Routing off for MAIL_SUBDOMAIN, which removes its records
#      (skipped when the snapshot shows Cloudflare's Email Routing MX at the
#      apex: Email Routing was already serving the zone before the deploy, and
#      this tooling does not risk turning it off);
#   3. deletes any record still present that is not in the snapshot and is
#      either MAIL_SUBDOMAIN or below it, or an Email Routing record
#      (Cloudflare's route*.mx.cloudflare.net MX or its SPF TXT) added
#      anywhere, e.g. at the apex by the dashboard's onboarding. It never
#      touches a record that is in the snapshot;
#   4. deletes the Worker and its Durable Objects (needs CF_ACCOUNT_ID);
#   5. diffs the zone against the snapshot. It passes only on an exact match.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib/cloudflare.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/cloudflare.sh"

snapshot="${1:-}"
dry=0
[[ "${2:-}" == --dry-run ]] && dry=1
[[ -f "$snapshot" ]] || {
  sed -n '2,17p' "$0"
  exit 2
}
cf_require

act() { # description, then the command
  local what="$1"
  shift
  if ((dry)); then
    echo "would: $what"
  else
    "$@" >/dev/null
    echo "done:  $what"
  fi
}

echo "teardown against $CF_API_BASE, zone $CF_ZONE_ID, $MAIL_SUBDOMAIN, Worker $WORKER_NAME"

# 1. Routing rules to the Worker.
while IFS=$'\t' read -r id address; do
  [[ -n "$id" ]] || continue
  act "delete routing rule $id ($address)" cf DELETE "zones/$CF_ZONE_ID/email/routing/rules/$id"
done < <(cf_worker_rules | jq -r '.[] | [(.id // .tag), .matchers[0].value] | @tsv')

# 2. Email Routing on the subdomain.
apex="${MAIL_SUBDOMAIN#*.}"
if jq -e --arg apex "$apex" 'any(.[]; .type == "MX" and .name == $apex and (.content | test("^route[0-9]+\\.mx\\.cloudflare\\.net$")))' "$snapshot" >/dev/null; then
  echo "skip:  Email Routing off (the snapshot shows Email Routing already serving $apex; remove $MAIL_SUBDOMAIN under Settings > Subdomains by hand)"
else
  act "turn off Email Routing for $MAIL_SUBDOMAIN" \
    cf DELETE "zones/$CF_ZONE_ID/email/routing/dns" "$(jq -nc --arg n "$MAIL_SUBDOMAIN" '{name: $n}')"
fi

# 3. Records the deploy added under the mail subdomain.
current="$(cf_dns_records)"
while IFS=$'\t' read -r id type name content; do
  [[ -n "$id" ]] || continue
  if in_mail_subdomain "$name"; then
    act "delete DNS $type $name $content" cf DELETE "zones/$CF_ZONE_ID/dns_records/$id"
  elif is_email_routing_record "$type" "$content"; then
    act "delete Email Routing DNS $type $name $content (outside $MAIL_SUBDOMAIN, added after the snapshot)" \
      cf DELETE "zones/$CF_ZONE_ID/dns_records/$id"
  else
    echo "LEAVE: $type $name $content (not in the snapshot, but outside $MAIL_SUBDOMAIN: check by hand)"
  fi
done < <(jq -r --argjson snap "$(jq -c '[.[].id]' "$snapshot")" \
  '.[] | select(.id as $i | $snap | index($i) | not) | [.id, .type, .name, .content] | @tsv' <<<"$current")

# 4. The Worker.
if [[ -n "${CF_ACCOUNT_ID:-}" ]]; then
  if ((dry)); then
    echo "would: delete Worker $WORKER_NAME and its Durable Objects"
  elif out="$( (cf DELETE "accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME?force=true") 2>&1)"; then
    echo "done:  delete Worker $WORKER_NAME and its Durable Objects"
  elif [[ "$out" == *10007* ]]; then
    echo "skip:  Worker $WORKER_NAME is already gone"
  else
    cf_die "deleting Worker $WORKER_NAME: $out"
  fi
else
  echo "skip:  Worker delete (set CF_ACCOUNT_ID, or run: cd infra/inbox-gateway && npx wrangler delete)"
fi

# 5. Back to the snapshot?
((dry)) && exit 0
after="$(mktemp)"
cf_dns_records >"$after"
if "$(dirname "${BASH_SOURCE[0]}")/cloudflare-dns.sh" diff "$snapshot" "$after" >/dev/null &&
  [[ "$(jq -S . "$after")" == "$(jq -S . "$snapshot")" ]]; then
  echo "teardown complete: the zone's DNS matches the snapshot exactly"
else
  "$(dirname "${BASH_SOURCE[0]}")/cloudflare-dns.sh" diff "$snapshot" "$after" || true
  cf_die "the zone does not match the snapshot after teardown (see above)"
fi
