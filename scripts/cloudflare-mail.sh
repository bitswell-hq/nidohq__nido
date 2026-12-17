#!/usr/bin/env bash
# Email Routing for the mail subdomain, inside the fence.
#
#   scripts/cloudflare-mail.sh verify-token        the token works
#   scripts/cloudflare-mail.sh enable              Email Routing on MAIL_SUBDOMAIN
#   scripts/cloudflare-mail.sh route-add ADDRESS   literal rule ADDRESS -> Worker
#   scripts/cloudflare-mail.sh route-list          rules that deliver to the Worker
#   scripts/cloudflare-mail.sh route-remove ADDRESS
#
# Cloudflare's catch-all rule covers the apex domain only. On a subdomain,
# every address needs its own literal rule, so each new alias gets one
# (`route-add`; scripts/inbox-demo.sh --live does it for you).
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib/cloudflare.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/cloudflare.sh"

usage() {
  sed -n '2,12p' "$0"
  exit 2
}

cf_require
cmd="${1:-}"
case "$cmd" in
  verify-token)
    cf GET user/tokens/verify | jq -r '"token status: \(.status)"'
    ;;
  enable)
    cf POST "zones/$CF_ZONE_ID/email/routing/dns" "$(jq -nc --arg n "$MAIL_SUBDOMAIN" '{name: $n}')" >/dev/null
    echo "Email Routing enabled for $MAIL_SUBDOMAIN"
    ;;
  route-add)
    address="${2:-}"
    [[ -n "$address" ]] || usage
    domain="${address#*@}"
    [[ "$domain" == "$MAIL_SUBDOMAIN" ]] || cf_die "$address is not on $MAIL_SUBDOMAIN"
    body="$(jq -nc --arg a "$address" --arg w "$WORKER_NAME" '{
      name: "nido-inbox \($a)",
      enabled: true,
      matchers: [{type: "literal", field: "to", value: $a}],
      actions: [{type: "worker", value: [$w]}]
    }')"
    id="$(cf POST "zones/$CF_ZONE_ID/email/routing/rules" "$body" | jq -r '.id // .tag')"
    echo "rule $id: $address -> $WORKER_NAME"
    ;;
  route-list)
    cf_worker_rules | jq -r '.[] | "\(.id // .tag)  \(.matchers[0].value)  enabled=\(.enabled)"'
    ;;
  route-remove)
    address="${2:-}"
    [[ -n "$address" ]] || usage
    ids="$(cf_worker_rules | jq -r --arg a "$address" '.[] | select(.matchers[0].value == $a) | .id // .tag')"
    [[ -n "$ids" ]] || cf_die "no rule for $address"
    for id in $ids; do
      cf DELETE "zones/$CF_ZONE_ID/email/routing/rules/$id" >/dev/null
      echo "removed rule $id ($address)"
    done
    ;;
  *) usage ;;
esac
