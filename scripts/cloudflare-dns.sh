#!/usr/bin/env bash
# DNS for the fenced mail deploy: add, never change.
#
#   scripts/cloudflare-dns.sh snapshot FILE      save every record in the zone
#   scripts/cloudflare-dns.sh diff BEFORE [AFTER]
#
# diff compares BEFORE with AFTER (a file, or the live zone when omitted) and
# passes only when every difference is an added record under MAIL_SUBDOMAIN.
# A changed or removed record, or an addition anywhere else, fails it: roll
# back with scripts/cloudflare-teardown.sh BEFORE.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib/cloudflare.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/cloudflare.sh"

usage() {
  sed -n '2,11p' "$0"
  exit 2
}

cmd="${1:-}"
case "$cmd" in
  snapshot)
    file="${2:-}"
    [[ -n "$file" ]] || usage
    cf_require
    mkdir -p "$(dirname "$file")"
    cf_dns_records >"$file"
    echo "saved $(jq length "$file") DNS records to $file"
    ;;
  diff)
    before="${2:-}"
    [[ -f "$before" ]] || usage
    if [[ -n "${3:-}" ]]; then
      after_json="$(jq -S . "$3")"
    else
      cf_require
      after_json="$(cf_dns_records)"
    fi
    report="$(jq -n --argjson b "$(jq -c . "$before")" --argjson a "$after_json" '
      ($b | map({key: .id, value: .}) | from_entries) as $bi
      | ($a | map({key: .id, value: .}) | from_entries) as $ai
      | {
          removed: [$b[] | select($ai[.id] == null)],
          changed: [$b[] | select($ai[.id] != null and $ai[.id] != .) | {before: ., after: $ai[.id]}],
          added: [$a[] | select($bi[.id] == null)]
        }')"
    status=0
    while IFS= read -r line; do
      printf 'REMOVED  %s\n' "$line"
      status=1
    done < <(jq -r '.removed[] | "\(.type) \(.name) \(.content)"' <<<"$report")
    while IFS= read -r line; do
      printf 'CHANGED  %s\n' "$line"
      status=1
    done < <(jq -r '.changed[] | "\(.before.type) \(.before.name): \(.before.content) -> \(.after.content)"' <<<"$report")
    while IFS=$'\t' read -r type name content; do
      if in_mail_subdomain "$name"; then
        printf 'added    %s %s %s\n' "$type" "$name" "$content"
      else
        printf 'OUTSIDE  %s %s %s (added outside %s)\n' "$type" "$name" "$content" "$MAIL_SUBDOMAIN"
        status=1
      fi
    done < <(jq -r '.added[] | [.type, .name, .content] | @tsv' <<<"$report")
    if ((status == 0)); then
      echo "dns diff: OK ($(jq '.added | length' <<<"$report") record(s) added under $MAIL_SUBDOMAIN; nothing else changed)"
    else
      echo "dns diff: FAILED: an existing record changed, or a record was added outside $MAIL_SUBDOMAIN" >&2
    fi
    exit "$status"
    ;;
  *) usage ;;
esac
