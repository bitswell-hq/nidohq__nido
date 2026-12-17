# shellcheck shell=bash
# Cloudflare API access for the inbox scripts, inside a fence: one zone, the
# mail subdomain's Email Routing, its DNS records, and the one Worker. Every
# call goes through cf(), which refuses anything else.
#
# Environment:
#   CLOUDFLARE_API_TOKEN  zone-scoped token (MORNING.md step 0 lists scopes)
#   CF_ZONE_ID            the nido.fyi zone id
#   CF_ACCOUNT_ID         needed only to delete the Worker on teardown
#   MAIL_SUBDOMAIN        default mail.nido.fyi
#   WORKER_NAME           default nido-inbox-gateway
#   CF_API_BASE           default https://api.cloudflare.com/client/v4
#                         (the rehearsal points it at a local mock)

CF_API_BASE="${CF_API_BASE:-https://api.cloudflare.com/client/v4}"
MAIL_SUBDOMAIN="${MAIL_SUBDOMAIN:-mail.nido.fyi}"
WORKER_NAME="${WORKER_NAME:-nido-inbox-gateway}"

cf_die() {
  printf 'cloudflare: %s\n' "$*" >&2
  exit 1
}

cf_require() {
  [[ -n "${CLOUDFLARE_API_TOKEN:-}" ]] || cf_die "set CLOUDFLARE_API_TOKEN"
  [[ -n "${CF_ZONE_ID:-}" ]] || cf_die "set CF_ZONE_ID"
  [[ "$MAIL_SUBDOMAIN" == *.* ]] || cf_die "MAIL_SUBDOMAIN must be a subdomain"
}

# The fence: method + path patterns this tooling may call.
cf_allowed() { # method path
  local m="$1" p="${2%%\?*}" z="zones/${CF_ZONE_ID:-}"
  case "$m $p" in
    "GET user/tokens/verify") return 0 ;;
    "GET $z/dns_records") return 0 ;;
    "DELETE $z/dns_records/"*) return 0 ;; # callers only pass mail-subdomain records
    "GET $z/email/routing" | "GET $z/email/routing/dns") return 0 ;;
    "POST $z/email/routing/dns" | "DELETE $z/email/routing/dns") return 0 ;;
    "GET $z/email/routing/rules" | "POST $z/email/routing/rules") return 0 ;;
    "DELETE $z/email/routing/rules/"*) return 0 ;;
    "DELETE accounts/${CF_ACCOUNT_ID:-none}/workers/scripts/$WORKER_NAME") return 0 ;;
  esac
  return 1
}

# cf METHOD PATH [JSON-BODY]: prints the response's .result; fails unless
# .success is true.
cf() {
  local method="$1" path="$2" body="${3:-}" out
  cf_allowed "$method" "$path" || cf_die "refused by the fence: $method $path"
  local args=(-sS -X "$method" -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN"
    -H "Content-Type: application/json")
  [[ -n "$body" ]] && args+=(--data "$body")
  out="$(curl "${args[@]}" "$CF_API_BASE/$path")" || cf_die "$method $path: request failed"
  if [[ "$(jq -r '.success // false' <<<"$out" 2>/dev/null)" != true ]]; then
    cf_die "$method $path: $(jq -c '.errors // .' <<<"$out" 2>/dev/null || echo "$out")"
  fi
  jq '.result' <<<"$out"
}

# Every DNS record in the zone, as a sorted array of the fields that matter.
cf_dns_records() {
  local page=1 pages=1 all='[]' out
  while ((page <= pages)); do
    out="$(curl -sS -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
      "$CF_API_BASE/zones/$CF_ZONE_ID/dns_records?per_page=100&page=$page")" ||
      cf_die "listing DNS records failed"
    [[ "$(jq -r '.success' <<<"$out")" == true ]] || cf_die "listing DNS records: $(jq -c '.errors' <<<"$out")"
    pages="$(jq -r '.result_info.total_pages // 1' <<<"$out")"
    all="$(jq -c --argjson acc "$all" '$acc + .result' <<<"$out")"
    page=$((page + 1))
  done
  jq -S '[.[] | {id, type, name, content, ttl, proxied, priority}] | sort_by(.name, .type, .content)' <<<"$all"
}

# True when NAME is the mail subdomain or below it.
in_mail_subdomain() {
  [[ "$1" == "$MAIL_SUBDOMAIN" || "$1" == *".$MAIL_SUBDOMAIN" ]]
}

# True for the records Email Routing adds: its MX hosts and its SPF include.
is_email_routing_record() { # type content
  [[ "$1" == MX && "$2" == route*.mx.cloudflare.net ]] ||
    [[ "$1" == TXT && "$2" == *"include:_spf.mx.cloudflare.net"* ]]
}

# The zone's Email Routing rules that deliver to our Worker.
cf_worker_rules() {
  local page=1 all='[]' out n
  while :; do
    out="$(cf GET "zones/$CF_ZONE_ID/email/routing/rules?per_page=50&page=$page")"
    n="$(jq 'length' <<<"$out")"
    all="$(jq -c --argjson acc "$all" '$acc + .' <<<"$out")"
    ((n == 50)) || break
    page=$((page + 1))
  done
  jq --arg w "$WORKER_NAME" '[.[] | select(any(.actions[]?; .type == "worker" and (.value | index($w))))]' <<<"$all"
}
