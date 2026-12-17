# Morning report: from 09:00 to the 10:00 meeting

Follow this from top to bottom. It says what is ready, what to deploy, the
steps (each pointing into [MORNING.md](MORNING.md), which has the command,
what success looks like and how to undo it), the demo, what to say about
its limits, and what to decide in the meeting.

**Version: first draft, 06:30.** The final version comes after the last merge
and fills in the merged list and the commit to deploy.

## 1. What is ready

Merged into `nido-inbox` on bitswell's fork: **nothing yet.** Merges start
with the kit; this list will show each PR as it lands.

| PR | What | State |
|---|---|---|
| [#135](https://github.com/bitswell-hq/nidohq__nido/pull/135) | Inbox core: key custody, HPKE sealing, mailboxes, relay store | open |
| [#137](https://github.com/bitswell-hq/nidohq__nido/pull/137) | HTTP relay: tokens, ACK, 45-day retention | open |
| [#142](https://github.com/bitswell-hq/nidohq__nido/pull/142) | `nido-inbox` CLI and the gateway's wasm functions | open |
| [#143](https://github.com/bitswell-hq/nidohq__nido/pull/143) | Gateway Email Worker for `mail.nido.fyi` | open |
| [#147](https://github.com/bitswell-hq/nidohq__nido/pull/147) | Morning kit: runbook, rehearsal, demo, Cloudflare scripts, NAMES.md | open |
| [#148](https://github.com/bitswell-hq/nidohq__nido/pull/148) | Sign in with Nido, end to end with Demo Notes | open |
| [#150](https://github.com/bitswell-hq/nidohq__nido/pull/150) | Sign in with Nido as the demo's optional final act | open |

Also ready, not needed for the deploy or the demo:

| PR | What | State |
|---|---|---|
| [#155](https://github.com/bitswell-hq/nidohq__nido/pull/155) | Inbox protocol spec, draft v1, with vectors generated from the code; REPORT.md across every lane | open |
| [#161](https://github.com/bitswell-hq/nidohq__nido/pull/161) | Name records on testnet: look a contact up by Nido name instead of a card | open |
| [#165](https://github.com/bitswell-hq/nidohq__nido/pull/165) | Writes to a name's mailbox gated by grants on testnet; revoking one stops that contact | open |
| [#169](https://github.com/bitswell-hq/nidohq__nido/pull/169) | The same, owned by a real Nido account: passkey-signed through Perch rules on testnet | open |

Messaging work from another lane (#152 to #154, #157) and the research
spikes (#130 to #134, #136, #138 to #141, #144 to #146, #156) are not needed
for the deploy or the demo either; their findings are in REPORT.md.

## 2. What to deploy

Deploy from **branch `nido-inbox`, commit `<filled in at 08:30>`**, the
commit the last rehearsal passed on.

Until the merges land, the same code is on branch
`fm/p2p-morning-kit-signin-act` (the kit with Sign in with Nido on top),
where `scripts/morning-rehearsal.sh` passes all 14 steps.

```sh
git fetch origin && git switch --detach <commit>
scripts/morning-rehearsal.sh      # must end "all steps passed" before you touch Cloudflare
```

## 3. Deploy (09:00 to 09:30)

Each step is in MORNING.md; times are shifted to start at 09:00.

| Time | Step | In MORNING.md |
|---|---|---|
| 09:00 | Preflight: doctor, rehearsal, API token | [step 0](MORNING.md#0-preflight-0800) |
| 09:05 | Snapshot DNS | [step 1](MORNING.md#1-snapshot-dns-0810) |
| 09:07 | Deploy the Worker | [step 2](MORNING.md#2-deploy-the-worker-0815) |
| 09:12 | Set secrets | [step 3](MORNING.md#3-set-the-secrets-0825) |
| 09:15 | Live check against the deployed Worker | [step 4](MORNING.md#4-live-check-0830) |
| 09:18 | Email Routing on `mail.nido.fyi` (dashboard first) | [step 5](MORNING.md#5-email-routing-on-mailnidofyi-0840) |
| 09:22 | DNS diff: additions only | [step 6](MORNING.md#6-dns-diff-0850) |
| 09:24 | Meeting inbox, first alias, its routing rule | [step 7](MORNING.md#7-route-an-alias-to-the-worker-0855) |
| 09:27 | Real test mail from your phone | [step 8](MORNING.md#8-send-a-real-test-mail-0905) |
| 09:30 | The sealed blob arrived and opens | [step 9](MORNING.md#9-confirm-the-sealed-blob-0910) |

**Go or no-go at 09:30.** If step 4, 6 or 9 failed, run teardown
([step 11](MORNING.md#11-teardown-after-the-meeting)) and give the demo
offline (below). Nothing in the meeting depends on the live deploy.

## 4. The demo (rehearse 09:30 to 09:50, give it at 10:00)

1. **The alias inbox, live** ([step 10](MORNING.md#10-rehearse-the-demo-0915)):
   `scripts/inbox-demo.sh --live $GATEWAY --pause`. It creates an alias and
   adds its routing rule. You send mail to it from your phone, and it shows
   that the relay holds only ciphertext, then opens the mail. Finally it
   revokes the alias and shows the next mail bounce.
2. **Backup, no network:** `scripts/demo-offline.sh --pause`, the same flow
   on this Mac alone.
3. **Optional final act, Sign in with Nido**
   ([step 10b](MORNING.md#10b-optional-final-act-sign-in-with-nido-0935)):
   `node infra/signin-provider/e2e/run.mjs --serve`. In Chrome: create a
   Nido account with a passkey, sign in to Demo Notes with a hidden alias,
   show the welcome email sealed and opened, then revoke Demo Notes.

## 5. What to say about it: caveats and demo limits

**Untested against the live service** (each has a dashboard fallback in
MORNING.md):

- Two Cloudflare API calls ran only against a local mock: turning on Email
  Routing for the subdomain, and a routing rule whose action is a Worker.
- `wrangler deploy` to the real account, real senders' mail servers, and
  delivery latency.
- **No catch-all on the subdomain.** Cloudflare's catch-all exists only for
  the apex domain, so each alias gets its own routing rule. A zone has a cap
  on rules.

**Demo limits** (choices made for tonight's demo, not the design):

- **Who may create an alias** is checked against one shared admin credential
  on the gateway. The design checks a per-account grant (Perch grants); that
  is the next rung.
- **Delivery credential.** The gateway holds one key from which it derives
  every mailbox's write token, so the gateway can deliver to any mailbox it
  routes. Per-sender revocable grants replace this in the design; #165
  shows them on testnet for mailboxes published next to a Nido name.
- **Unlocking.** The demo inbox opens with a labelled test key, and every
  command prints a TEST KEY banner. The passkey path works in the CLI and in
  Sign in with Nido (a virtual or localhost passkey), but no app yet hands a
  platform passkey's PRF output to the inbox.
- **Sign in with Nido** runs on localhost only, with a labelled test signing
  key and stand-in grant checks. Its pages show a TEST KEYS banner.
- **The gateway reads each mail briefly** while sealing it. It keeps no
  plaintext and logs only the alias and the outcome.
- **Alias space and rate limits.** Random aliases come from about 369,000
  combinations. The demo Worker's API has no rate limiting.

## 6. Open questions for the meeting

From [NAMES.md](NAMES.md), plus what tonight's work raised:

1. **The production mail domain:** a dedicated apex domain (one catch-all,
   no per-alias rules) instead of `mail.nido.fyi`. Which name?
2. **Name addresses:** one per account or several; what a name is tied to
   (the Nido account, so it survives device loss); whether a released name
   can ever be reused.
3. **Local-part rules:** ASCII only as built; reserved role names; reserving
   the random-alias shape so a chosen name never looks like an alias.
4. **Random alias space:** enough at about 369,000, or a larger space?
5. **Forwarding an alias to Gmail or iCloud** (spike r2): works for up to
   200 verified addresses per account, then needs outbound mail. Offer it?
6. **Post-quantum sealing** (spike r1): X-Wing costs about 1.1 KB per mail
   and a 1.2 KB alias key. Make it the default now or later?
7. **Replies from aliases:** out of scope today, and it decides SPF, DKIM
   and DMARC for the mail domain.
8. **Contact by name** (#161, #165, #169): publish an inbox record next to Nido
   names? An open record lets anyone who knows the name write; a gated one
   takes mail only from contacts the owner granted, one revocable grant each.
   Which should be the default?
