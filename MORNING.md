# Morning runbook: the alias inbox on mail.nido.fyi

08:00 to 10:00: deploy the gateway Worker, route mail for `mail.nido.fyi` to it,
prove a real email arrives sealed, and rehearse the demo for the 10:00 meeting.

Every step below has a rehearsal of the same name in
[`scripts/morning-rehearsal.sh`](scripts/morning-rehearsal.sh) (`stepN`), run
against local stand-ins: Cloudflare's API is a local mock started from a fixture
zone, the Worker runs under `wrangler dev`, and `.eml` files go through the
Worker's real `email()` handler. Run it first (step 0). If it is green, every
command below has already run once tonight against a stand-in.

| Time | Step | Proved by |
|---|---|---|
| 08:00 | [0. Preflight](#0-preflight-0800) | `step0`: doctor, every test suite, the Worker suite under `wrangler dev` |
| 08:10 | [1. Snapshot DNS](#1-snapshot-dns-0810) | `step1` |
| 08:15 | [2. Deploy the Worker](#2-deploy-the-worker-0815) | `step2`: `wrangler deploy --dry-run`, then the same bundle under `wrangler dev` |
| 08:25 | [3. Set secrets](#3-set-the-secrets-0825) | `step3`: `/health` ok with secrets, not ok without |
| 08:30 | [4. Live check](#4-live-check-0830) | `step4` (and `step4b` for the external-relay option) |
| 08:40 | [5. Email Routing on mail.nido.fyi](#5-email-routing-on-mailnidofyi-0840) | `step5` |
| 08:50 | [6. DNS diff](#6-dns-diff-0850) | `step6`, plus `scripts/test-cloudflare-teardown.sh` |
| 08:55 | [7. Route an alias to the Worker](#7-route-an-alias-to-the-worker-0855) | `step7` |
| 09:05 | [8. Send a real test mail](#8-send-a-real-test-mail-0905) | `step8` |
| 09:10 | [9. Confirm the sealed blob](#9-confirm-the-sealed-blob-0910) | `step9` |
| 09:15 | [10. Rehearse the demo](#10-rehearse-the-demo-0915) | `step10`: live script, passkey unlock, test-key unlock, offline backup |
| 09:35 | [10b. Optional final act: Sign in with Nido](#10b-optional-final-act-sign-in-with-nido-0935) | `step10b`: the whole act in headless Chromium, then `--serve` |
| 09:45 | Buffer | |
| after | [11. Teardown](#11-teardown-after-the-meeting) | `step11` and `scripts/test-cloudflare-teardown.sh` |

**One change from the plan:** Cloudflare's catch-all rule only exists for the
apex domain. A subdomain like `mail.nido.fyi` gets **literal** rules, one per
address. So step 7 adds one rule per alias (`scripts/cloudflare-mail.sh
route-add`, which the live demo runs for you) instead of a single catch-all.
The Worker already rejects any address it does not know, so a catch-all would
change nothing about who gets mail. For production, see NAMES.md (a dedicated
apex mail domain gets one catch-all).

**If anything goes wrong at any step:** run step 11 (teardown) against the
snapshot from step 1, and give the demo offline (`scripts/demo-offline.sh`).

Everything runs from the repository root.

---

## 0. Preflight (08:00)

```sh
scripts/doctor.sh                      # every [kit] line PASS
scripts/morning-rehearsal.sh           # ~1 min once built; ends "all steps passed"
export PATH="$PWD/crates/nido-inbox/target/debug:$PATH"   # nido-inbox, built by the rehearsal

umask 077; mkdir -p ~/nido-inbox-live  # secrets and the snapshot live here, not in the repo
export CLOUDFLARE_API_TOKEN=...        # paste, do not type it into a logged shell
export CF_ZONE_ID=...                  # nido.fyi zone id (dashboard: Overview, right column)
export CF_ACCOUNT_ID=...               # account id (same panel); used by teardown
scripts/cloudflare-mail.sh verify-token
```

The API token needs, restricted to the `nido.fyi` zone: **Zone > DNS: Read**,
**Zone > Email Routing Rules: Edit**, **Zone > Zone Settings: Edit** (turns
Email Routing on and off for the subdomain), and **Account > Workers Scripts:
Edit** (deploy and delete). `wrangler` uses the same token from
`CLOUDFLARE_API_TOKEN`, or `npx wrangler login`.

- **Success:** doctor has no `[kit]` FIX; the rehearsal prints `morning
  rehearsal: all steps passed`; `token status: active`.
- **Undo:** nothing changed.
- **If** `verify-token` fails on an account-owned token: that endpoint is for
  user tokens. Check the token in the dashboard and go on.

## 1. Snapshot DNS (08:10)

```sh
scripts/cloudflare-dns.sh snapshot ~/nido-inbox-live/dns-before.json
jq -r '.[] | select(.type == "MX") | "\(.name) \(.content)"' ~/nido-inbox-live/dns-before.json
```

- **Success:** `saved N DNS records to ...`. The second line lists any MX
  records the zone already has; nothing below touches them. If they are
  Cloudflare's own (`routeN.mx.cloudflare.net` at `nido.fyi`), Email Routing
  already serves the apex: teardown then leaves Email Routing on and says to
  remove the subdomain by hand.
- **Undo:** read-only.
- **Proved by:** `step1` (the fixture zone has 125 records, so pagination is
  covered).

## 2. Deploy the Worker (08:15)

```sh
(cd infra/inbox-gateway && npm ci && npm run build && npx wrangler deploy)
export GATEWAY=https://nido-inbox-gateway.<your-subdomain>.workers.dev   # printed by deploy
curl -s $GATEWAY/health
```

- **Success:** deploy prints the `workers.dev` URL; `/health` answers
  `{"ok":false,...}` because the secrets are not set yet. No mail reaches the
  Worker: no routing rule points at it.
- **Undo:** `(cd infra/inbox-gateway && npx wrangler delete)`, or step 11.
- **Proved by:** `step2` builds the deploy bundle with `wrangler deploy
  --dry-run` and runs the same code under `wrangler dev`. Not proved: the real
  account accepting the Durable Object migration (SQLite-backed, allowed on the
  free plan).

## 3. Set the secrets (08:25)

```sh
openssl rand -hex 32 | tr -d '\n' > ~/nido-inbox-live/admin-token
openssl rand -hex 32 | tr -d '\n' > ~/nido-inbox-live/gateway-key
(cd infra/inbox-gateway &&
  npx wrangler secret put ADMIN_TOKEN < ~/nido-inbox-live/admin-token &&
  npx wrangler secret put GATEWAY_KEY < ~/nido-inbox-live/gateway-key)
curl -s $GATEWAY/health
```

`ADMIN_TOKEN` guards alias creation and revocation. `GATEWAY_KEY` derives each
mailbox's write token: keep it, because changing it locks the Worker out of the
mailboxes made under the old one. Strip the newline as above: the Worker only
accepts 64 hex characters.

- **Success:** `{"ok":true,"service":"nido-inbox-gateway","mail_domain":"mail.nido.fyi","relay":"built-in"}`.
- **Undo:** `npx wrangler secret delete ADMIN_TOKEN` (the Worker goes back to
  `ok:false` and refuses all mail).
- **Proved by:** `step3`: ok with the secrets, `ok:false` from the same Worker
  without them.

## 4. Live check (08:30)

The whole gateway suite against the deployed Worker, before any real mail is
routed to it: three aliases, ten fixture emails sealed and opened, write-token
checks, ACK, revoked and unknown addresses bounce the same way.

```sh
export NIDO_INBOX_ADMIN_TOKEN="$(cat ~/nido-inbox-live/admin-token)"
nido-inbox check-gateway --gateway $GATEWAY --via replay
```

- **Success:** ends `gateway check passed`.
- **Undo:** none needed. The check revokes the aliases it made (revoked aliases
  stay as tombstones and are never reissued).
- **Proved by:** `step4` (`--via replay` and `--via local`, the Worker's
  `email()` handler); the same suite is `npm test` in `infra/inbox-gateway`.
  `step4b` proves the optional `RELAY_URL` (external relay) configuration.

## 5. Email Routing on mail.nido.fyi (08:40)

In the dashboard: **nido.fyi > Email > Email Routing > Settings > Subdomains >
Add subdomain**, enter `mail`. Cloudflare adds MX and SPF records for
`mail.nido.fyi`. The script does the same through the API:

```sh
scripts/cloudflare-mail.sh enable
dig +short MX mail.nido.fyi
```

**Watch for:** if Email Routing was never on for `nido.fyi`, the dashboard may
first offer to set it up for the apex (MX records for `nido.fyi`, a catch-all).
Do not accept apex records: they would take over mail for `@nido.fyi`. Step 6
catches it if it happens anyway, and teardown removes Email Routing records
added at the apex.

- **Success:** `dig` shows `route1/2/3.mx.cloudflare.net` (allow a minute).
- **Undo:** dashboard, Subdomains, remove `mail`; or step 11.
- **Proved by:** `step5` against the mock. The API request body for a
  subdomain follows Cloudflare's API reference but has not run against the real
  API: if `enable` fails, use the dashboard.

## 6. DNS diff (08:50)

```sh
scripts/cloudflare-dns.sh diff ~/nido-inbox-live/dns-before.json
```

- **Success:** `dns diff: OK (N record(s) added under mail.nido.fyi; nothing
  else changed)`. Each added record is listed.
- **If it fails** (`REMOVED`, `CHANGED` or `OUTSIDE` lines): stop, run step 11,
  and give the demo offline.
- **Undo:** read-only.
- **Proved by:** `step6`; `scripts/test-cloudflare-teardown.sh` also proves that
  a changed record and records added at the apex fail the diff.

## 7. Route an alias to the Worker (08:55)

Make the meeting inbox, its first alias, and that alias's literal rule:

```sh
export NIDO_INBOX_HOME=~/nido-inbox-live/meeting-inbox
nido-inbox init --gateway $GATEWAY --test-key \
  --admin-token-file ~/nido-inbox-live/admin-token \
  --recovery-key-out ~/nido-inbox-live/recovery-key
nido-inbox alias create --label meeting          # prints e.g. quiet-otter-42@mail.nido.fyi
scripts/cloudflare-mail.sh route-add quiet-otter-42@mail.nido.fyi
scripts/cloudflare-mail.sh route-list
```

Dashboard equivalent: **Email Routing > Routing rules > Create address**,
custom address on `mail.nido.fyi`, action **Send to a Worker**,
`nido-inbox-gateway`.

- **Success:** `route-list` shows the address with `enabled=true`.
- **Undo:** `scripts/cloudflare-mail.sh route-remove quiet-otter-42@mail.nido.fyi`
  (and `nido-inbox alias revoke` for the alias itself).
- **Proved by:** `step7`. The rule's Worker action format follows the API
  reference and has not run against the real API: if `route-add` fails, use
  the dashboard.

## 8. Send a real test mail (09:05)

From any mail account (phone is fine), send a message to the alias. In a
second terminal, watch the Worker:

```sh
(cd infra/inbox-gateway && npx wrangler tail)
```

- **Success:** the tail shows
  `{"event":"deliver","alias":"quiet-otter-42","outcome":"delivered","seq":1}`
  and the sender gets no bounce. The log never holds sender, subject or body.
- **If** the sender gets `5.1.1 Address does not exist`: the alias is not in
  this Worker (wrong `NIDO_INBOX_HOME` or gateway). **If** nothing arrives:
  check `dig +short MX mail.nido.fyi` and that the rule is enabled.
- **Undo:** nothing.
- **Proved by:** `step8` (an `.eml` through the Worker's `email()` handler via
  `wrangler dev`'s local email endpoint).

## 9. Confirm the sealed blob (09:10)

```sh
nido-inbox inbox --show-ciphertext
```

- **Success:** for your message, `sealed: yes, NIB1 envelope (...)`, `subject
  visible in what the relay holds: no`, then the message opened on this device
  with your subject.
- **Undo:** nothing (`--ack` would delete it from the relay; leave it).
- **Proved by:** `step9`.

## 10. Rehearse the demo (09:15)

The demo creates an alias, sends mail to it, shows the relay holds only
ciphertext, opens it, then revokes the alias and shows the next mail bounce.

```sh
# Live, with real mail (adds the alias's rule itself when CLOUDFLARE_API_TOKEN
# and CF_ZONE_ID are set):
scripts/inbox-demo.sh --live $GATEWAY --pause

# The backup, no network at all (the same sealing code, compiled natively):
scripts/demo-offline.sh --pause
```

Opening the mail: the inbox is unlocked by the **labelled test key** (every
command prints a `TEST KEY` banner: say so in the room). The passkey path takes
a passkey's PRF output instead (`--unlock passkey` with
`NIDO_INBOX_PRF_SECRET`); it is rehearsed, but no app hands the CLI a real PRF
output yet, so use the test key for the meeting.

- **Success:** each run ends `Demo complete (live)` / `Demo complete
  (offline)`.
- **Undo:** the live demo's alias is revoked by the demo itself; remove its
  rule with `scripts/cloudflare-mail.sh route-remove <alias>` or step 11.
- **Proved by:** `step10`: the live script against the stand-in Worker, the
  passkey unlock (and a different PRF output failing to open it), the test-key
  run, and the offline backup.

## 10b. Optional final act: Sign in with Nido (09:35)

The meeting's closer, if there is time: a made-up app, Demo Notes, signs in
with Nido. The user taps a passkey, the app gets a private user id and a hidden
alias, and its welcome email lands sealed in the inbox. Revoking the app
switches the alias off. Everything runs on this Mac: the provider and the
gateway Worker under `wrangler dev`, Demo Notes on localhost. Nothing touches
the deployed Worker or Cloudflare.

```sh
(cd infra/signin-provider && npm ci) && (cd examples/demo-notes && npm ci)   # once
node infra/signin-provider/e2e/run.mjs --serve
```

It builds what it needs and then prints `Running.` with three URLs and the
command that reads the inbox. Use Chrome, so the passkey is a real Touch ID
passkey on `localhost`, made just for this:

1. **Create a Nido account** at the printed `/register` URL: any name; for
   alias keys, paste the contents of the printed `pool.json`.
2. **Open Demo Notes** (port 13000) and press **Sign in with Nido**. On the
   consent page, the hidden alias is preselected: accept. Demo Notes shows
   "Signed in with Nido as" an alias address, its own user id for you, and the
   welcome email's outcome.
3. **The welcome email arrived sealed:** run the printed `nido-signin-device
   ... inbox` command. Each message shows `sealed_bytes` (what the relay
   stored), `"sealed_has_plaintext": false` (the stored blob holds neither
   subject nor body), then the opened `subject` and `body`.
4. **Revoke** Demo Notes on the printed `/account` page. Back in Demo Notes,
   **Check access with Nido** is refused, and **Email me my notes** bounces
   (`5.1.1`, like any unknown address).

The provider's pages show a **TEST KEYS** banner: the signing key and the
grant checks are stand-ins. Say so in the room.

- **Success:** each of the four beats as above. Stop with Ctrl-C.
- **Undo:** Ctrl-C stops everything; its state is in temporary directories.
- **If it will not start:** skip the act. The scripted run
  (`node infra/signin-provider/e2e/run.mjs --artifacts <dir>`) leaves
  screenshots of every beat in `<dir>` to show instead.
- **Proved by:** `step10b`: the same flow end to end in headless Chromium
  with a virtual passkey (19 checks), then `--serve` started and its three
  pages answering.

## 11. Teardown (after the meeting)

```sh
scripts/cloudflare-teardown.sh ~/nido-inbox-live/dns-before.json --dry-run
scripts/cloudflare-teardown.sh ~/nido-inbox-live/dns-before.json
```

In order: deletes every routing rule that targets `nido-inbox-gateway`, turns
Email Routing off for `mail.nido.fyi`, deletes records that are not in the
snapshot and are under `mail.nido.fyi` (or are Email Routing records added at
the apex), deletes the Worker with its Durable Objects (all stored mail and
routes), then diffs against the snapshot. It never touches a record in the
snapshot. Every call goes through a fence (`scripts/lib/cloudflare.sh`) that
refuses anything else: other Workers, other zones, record edits, the zone's
catch-all.

- **Success:** `teardown complete: the zone's DNS matches the snapshot exactly`.
- **Undo:** redeploy from step 2 (stored mail is gone).
- **Proved by:** `step11`, and `scripts/test-cloudflare-teardown.sh`.

---

## What the rehearsal cannot prove

- The real API's acceptance of the two Email Routing calls (enable a subdomain,
  a rule with a Worker action). Both have a dashboard path above.
- Mail delivery latency through Cloudflare, and real senders' MTAs.
- The zone's limit on Email Routing rules (one per alias on a subdomain).
- `wrangler deploy` against the real account.
