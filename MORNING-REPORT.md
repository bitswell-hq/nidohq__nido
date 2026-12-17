# Morning report: from 09:00 to the 10:00 meeting

Follow this from top to bottom. It says what is ready, what to deploy, the
steps (each pointing into [MORNING.md](MORNING.md), which has the command,
what success looks like and how to undo it), the demo, what to say about
its limits, and what to decide in the meeting.

**Version: final, 08:35 EST (13:35 UTC).** Nothing has been merged into
`nido-inbox`. You deploy from the kit's branch, `fm/p2p-morning-kit` at
`7c548427`, whatever happens to the merges. Merging the overnight work is
a decision for the 09:00 review, not something already done:
[section 7](#7-merge-order) proposes
[#174](https://github.com/bitswell-hq/nidohq__nido/pull/174) (37 PRs in
order), then [#175](https://github.com/bitswell-hq/nidohq__nido/pull/175)
(the last five), with the five baseline checks waived.
[Section 8](#8-integration-rehearsal) shows the rehearsal passing on both.

## 1. What is ready

Merged into `nido-inbox` on bitswell's fork: **nothing.** Every PR below is
open. The kit, #147, contains #135, #137, #142 and #143, so it deploys on
its own.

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

Native messaging from another lane is finished but not needed for the
deploy or the demo: sessions and the CLI (#153, #154), the app shells
(#157, #160), rich messages (#166), a second device (#171) and files
(#173), with invites (#170, #172) and a post-quantum handshake (#167). The
research spikes (#130 to #134, #136, #138 to #141, #144 to #146, #152,
#156, #158, #164) and the other ladder rungs (#159 wake-ups, #162 private
fetch, #163 outbound mail design, #168 group chats) are not needed either.
Their findings are in REPORT.md, and the design limits of messaging are in
`spec/SECURITY-SEAMS.md`.

## 2. What to deploy

Deploy from **branch `fm/p2p-morning-kit`, commit `7c548427`**, the head of
[#147](https://github.com/bitswell-hq/nidohq__nido/pull/147), whether or not
#174 and #175 are merged first. The rehearsal passes on a fresh clone of it.

The optional final act (Sign in with Nido) is not in the kit. It comes from
#148 and #150, on branch `fm/p2p-morning-kit-signin-act` (`6daa7830`).
That branch is the kit plus those two PRs, and the rehearsal passes there
too, step 10b included. The act runs on localhost only, so it does not
change what you deploy: to give it, run it from a checkout of that branch.

```sh
git fetch origin && git switch --detach 7c548427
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

**Open items, not needed for the demo:**

- **The upstream re-cut is built but not on the fork.** It is 23
  `upstream/*` branches, indexed by
  [#176](https://github.com/bitswell-hq/nidohq__nido/pull/176). Pushing
  them needs a credential with the `workflow` scope, because upstream
  `main`'s own commits change `.github/workflows`. None of the 23 branches
  changes `.github` itself. The push is one prepared command
  (`push-upstream-stack.sh`, kept outside the repo), waiting for approval.

## 7. Merge order

**Proposed for the 09:00 review: two merges, in this order.** Not done:
nothing has been merged. Each needs the same five baseline checks waived
(see Checks below). On both PRs CI finished with exactly those five
failing and 11 passing; Agent host (macos-latest) was cancelled, as on the
baseline run.

1. **[#174](https://github.com/bitswell-hq/nidohq__nido/pull/174)
   "Integrate the overnight inbox work"** (branch `fm/p2p-integration-all`,
   `4fc8835a`). It merges 37 of the PRs below in order, each with a merge
   commit, so each shows as merged when #174 lands. Its conflicts were all
   both sides adding next to each other: workspace members, `Cargo.lock`,
   spec table rows, CLI `mod` lines.
2. **[#175](https://github.com/bitswell-hq/nidohq__nido/pull/175)
   "Integrate invites, invite by name, MLS groups, wake-ups and private
   fetch"** (branch `fm/p2p-integration-followup`, `a5b97d44`). It builds on
   #174 and adds the five PRs that edit the same code as PRs in #174 (#159,
   #162, #168, #170, #172). Those overlaps needed a few fixes to the code
   itself: write grants for mailbox delete, write limits for invites, and
   the mapping of invite errors.

Then #151, this report.

The rehearsal passes on a fresh clone of each (section 8).

**Fallback: one PR at a time**, in the order below.

Every open PR against `nido-inbox`, in the order to merge them: the kit
first (it contains #135, #137, #142 and #143, which close with it), then
the spikes that add files only, then the stacked PRs, each after the PR it
stacks on. #149 was the CI baseline run, closed unmerged.

**Checks.** Five checks fail on `nido-inbox` itself, before any of this
work: Scout (dkim-registry), Scout (email-guardian), Scout
(enclave-image-registry), Scout (grant-signer) and E2E (fast UI + CDP).
The baseline run, [#149](https://github.com/bitswell-hq/nidohq__nido/pull/149)
(`nido-inbox` unchanged, closed unmerged), finished with exactly these five
failing and the other 11 passing. Below, "baseline" counts those five. No
finished check on any PR fails outside them. "Cancelled" and "queued" runs
did not finish (states as of 13:35 UTC).

**Conflicts.** Rows 1 to 25 merge cleanly in this order. Rows 26 to 38
change the same files as PRs ahead of them, so each needs a merge from
`nido-inbox` on its branch once the PRs named in its last column have
landed. Row 39, this report, merges cleanly last.

| # | PR | What | Stacks on | Checks | Before it merges |
|---|---|---|---|---|---|
| 1 | [#147](https://github.com/bitswell-hq/nidohq__nido/pull/147) | Morning kit: runbook, rehearsal, demo, fenced Cloudflare scripts, NAMES.md | #143 (contains #135, #137, #142, #143) | 11/18 pass, 5 baseline, 1 cancelled |  |
| 2 | [#130](https://github.com/bitswell-hq/nidohq__nido/pull/130) | Spike r1: post-quantum sealing, HPKE over X-Wing | nido-inbox | 12/18 pass, 5 baseline |  |
| 3 | [#131](https://github.com/bitswell-hq/nidohq__nido/pull/131) | Spike: root key wrapped by passkey PRF and recovery words | nido-inbox | 11/18 pass, 5 baseline, 1 cancelled |  |
| 4 | [#132](https://github.com/bitswell-hq/nidohq__nido/pull/132) | Spike r10: yearly cost model for inbox mail | nido-inbox | 12/18 pass, 5 baseline |  |
| 5 | [#133](https://github.com/bitswell-hq/nidohq__nido/pull/133) | Spike r4: per-app encryption keys through Sign in with Nido | nido-inbox | 11/18 pass, 5 baseline, 1 cancelled |  |
| 6 | [#134](https://github.com/bitswell-hq/nidohq__nido/pull/134) | Spike r12: Nido names as Bluesky handles | nido-inbox | 11/18 pass, 5 baseline, 1 cancelled |  |
| 7 | [#136](https://github.com/bitswell-hq/nidohq__nido/pull/136) | Spike r11: guardian recovery of the root key, Pedersen VSS | nido-inbox | 10/18 pass, 5 baseline, 2 cancelled |  |
| 8 | [#138](https://github.com/bitswell-hq/nidohq__nido/pull/138) | Spike r13: SEP-2 federation for Nido names on testnet | nido-inbox | 10/18 pass, 5 baseline, 2 cancelled |  |
| 9 | [#139](https://github.com/bitswell-hq/nidohq__nido/pull/139) | Spike r6: ID tokens and name records signed with ML-DSA-65 | nido-inbox | 9/18 pass, 2 baseline, 6 cancelled |  |
| 10 | [#140](https://github.com/bitswell-hq/nidohq__nido/pull/140) | Spike r9: inbox mailbox ops mapped onto SimpleX SMP | nido-inbox | 9/18 pass, 4 baseline, 4 cancelled |  |
| 11 | [#141](https://github.com/bitswell-hq/nidohq__nido/pull/141) | Spike r5: associated domains for iPhone passkeys, mocked | nido-inbox | 7/18 pass, 3 baseline, 7 cancelled |  |
| 12 | [#146](https://github.com/bitswell-hq/nidohq__nido/pull/146) | Spike r7: hash-only STARK proof of an old Nido name | nido-inbox | 3/18 pass, 1 baseline, 13 cancelled |  |
| 13 | [#158](https://github.com/bitswell-hq/nidohq__nido/pull/158) | Spike r15: Plonky3 STARK verifier as a Soroban contract | nido-inbox | 0/18 pass, 18 cancelled |  |
| 14 | [#164](https://github.com/bitswell-hq/nidohq__nido/pull/164) | Spike r8: count flagged messages on the relay under TFHE | nido-inbox | 12/18 pass, 5 baseline |  |
| 15 | [#144](https://github.com/bitswell-hq/nidohq__nido/pull/144) | Spike r3: local IMAP bridge that opens sealed inbox mail | #135 | 8/18 pass, 1 baseline, 8 cancelled |  |
| 16 | [#145](https://github.com/bitswell-hq/nidohq__nido/pull/145) | Spike r2: per-alias forwarding to an existing inbox | #143 | 1/18 pass, 16 cancelled |  |
| 17 | [#152](https://github.com/bitswell-hq/nidohq__nido/pull/152) | Spike: two-member openmls group over the inbox relay | #137 | 0/18 pass, 18 cancelled |  |
| 18 | [#163](https://github.com/bitswell-hq/nidohq__nido/pull/163) | Outbound mail from aliases, design only (spec) | #137 | 12/18 pass, 5 baseline |  |
| 19 | [#148](https://github.com/bitswell-hq/nidohq__nido/pull/148) | Sign in with Nido, end to end with Demo Notes | #143 | 0/18 pass, 18 cancelled |  |
| 20 | [#150](https://github.com/bitswell-hq/nidohq__nido/pull/150) | Sign in with Nido as the demo's optional final act | #147, #148 | 11/18 pass, 5 baseline, 1 cancelled |  |
| 21 | [#156](https://github.com/bitswell-hq/nidohq__nido/pull/156) | Spike r14: sign in to a Matrix homeserver with Nido | #148 | 0/18 pass, 18 cancelled |  |
| 22 | [#155](https://github.com/bitswell-hq/nidohq__nido/pull/155) | Inbox protocol spec draft v1, vectors from the code; REPORT.md across lanes | #147 | 11/18 pass, 5 baseline, 1 cancelled |  |
| 23 | [#161](https://github.com/bitswell-hq/nidohq__nido/pull/161) | Name records on testnet; look a contact up by name | #155 | 11/18 pass, 5 baseline, 1 cancelled |  |
| 24 | [#165](https://github.com/bitswell-hq/nidohq__nido/pull/165) | Name mailboxes gated by revocable write grants on testnet | #161 | 11/18 pass, 5 baseline, 1 cancelled |  |
| 25 | [#169](https://github.com/bitswell-hq/nidohq__nido/pull/169) | A passkey Nido account owns the name record on testnet | #165 | 12/18 pass, 5 baseline |  |
| 26 | [#153](https://github.com/bitswell-hq/nidohq__nido/pull/153) | One-to-one messaging sessions over inbox mailboxes | #142 | 0/18 pass, 18 cancelled | conflicts: #148 (Cargo.toml members, SECURITY-SEAMS rows), #165 (Cargo.lock, derive.rs, inbox-relay.md) |
| 27 | [#154](https://github.com/bitswell-hq/nidohq__nido/pull/154) | `nido-inbox msg` commands and a two-process messaging script | #153, #147 | 0/18 pass, 18 cancelled | as #153 |
| 28 | [#170](https://github.com/bitswell-hq/nidohq__nido/pull/170) | One-use invite links that seed a first contact | #154 | 11/18 pass, 5 baseline, 1 cancelled | as #153, and #165 (cli main.rs, relay.rs) |
| 29 | [#172](https://github.com/bitswell-hq/nidohq__nido/pull/172) | An invite with a Nido name, on testnet | #170, #161 | 11/18 pass, 5 baseline, 1 cancelled | as #153 |
| 30 | [#157](https://github.com/bitswell-hq/nidohq__nido/pull/157) | UniFFI Messenger for the iOS and Android apps | #154 | 0/18 pass, 18 cancelled | as #153 |
| 31 | [#160](https://github.com/bitswell-hq/nidohq__nido/pull/160) | SwiftUI and Compose shells over the Rust core | #157 | 0/18 pass, 18 cancelled | as #153 |
| 32 | [#166](https://github.com/bitswell-hq/nidohq__nido/pull/166) | Replies, reactions, edits, deletes, receipts, disappearing messages | #160 | 11/18 pass, 5 baseline, 1 cancelled | as #153 |
| 33 | [#167](https://github.com/bitswell-hq/nidohq__nido/pull/167) | Post-quantum hybrid handshake behind SessionCrypto | #160 | 11/18 pass, 5 baseline, 1 cancelled | as #153 |
| 34 | [#171](https://github.com/bitswell-hq/nidohq__nido/pull/171) | Link a second device, with an encrypted history archive | #166 | 12/18 pass, 5 baseline | as #153 |
| 35 | [#173](https://github.com/bitswell-hq/nidohq__nido/pull/173) | Files as sealed blobs, the key inside the message | #171 | 11/18 pass, 5 baseline, 1 cancelled | as #153 |
| 36 | [#168](https://github.com/bitswell-hq/nidohq__nido/pull/168) | MLS group chats over the relay, with invite links | #147 | 11/18 pass, 5 baseline, 1 cancelled | conflicts: #148 and #153 (Cargo.toml, Cargo.lock), #165 (derive.rs, cli main.rs) |
| 37 | [#159](https://github.com/bitswell-hq/nidohq__nido/pull/159) | Content-free wake-ups through a push gateway | #137 | 0/18 pass, 18 cancelled | conflicts: #153 (relay server.rs), #165 (relay server.rs and binary) |
| 38 | [#162](https://github.com/bitswell-hq/nidohq__nido/pull/162) | Private fetch through a second relay | #137 | 0/18 pass, 18 cancelled | conflicts: #148, #153, #159, #165, #168 (Cargo files, relay server and binary) |
| 39 | [#151](https://github.com/bitswell-hq/nidohq__nido/pull/151) | This morning report | #150 | 11/18 pass, 5 baseline, 1 cancelled |  |

## 8. Integration rehearsal

`scripts/morning-rehearsal.sh` on each integration, each on a fresh clone
with nothing installed beforehand:

- **#174, `4fc8835a`:** branch `fm/p2p-integration-all` cloned from the
  fork, which is `nido-inbox` (`55122856`) plus 37 PRs. In the same tree,
  `cargo test --workspace` and `cargo clippy --all-targets -D warnings`
  pass in `crates/nido-inbox` with `test-stand-ins` on, and so does
  `cargo fmt --check`.
- **#175, `a5b97d44`:** branch `fm/p2p-integration-followup` cloned from
  the fork: #174 (as of `612396f2`) plus the last five PRs.
- **Clean subset, `832c07a2`:** `nido-inbox` plus only the 26 PRs that merge
  with no conflict at all (rows 1 to 25 and row 39), merged in a temporary
  local clone.

| Step | What | #174 `4fc8835a` | #175 `a5b97d44` | Clean subset `832c07a2` |
|---|---|---|---|---|
| 0 | Preflight: doctor, builds, all test suites | PASS | PASS | PASS |
| 1 | Snapshot the zone's DNS | PASS | PASS | PASS |
| 2 | Deploy the gateway Worker | PASS | PASS | PASS |
| 3 | Set secrets; /health ok | PASS | PASS | PASS |
| 4 | Live check: check-gateway (replay and email paths) | PASS | PASS | PASS |
| 4b | Optional: external relay (RELAY_URL) | PASS | PASS | PASS |
| 5 | Turn on Email Routing for mail.nido.fyi | PASS | PASS | PASS |
| 6 | DNS diff: only additions under mail.nido.fyi | PASS | PASS | PASS |
| 7 | Meeting inbox, first alias, its routing rule | PASS | PASS | PASS |
| 8 | Send a test mail to the alias | PASS | PASS | PASS |
| 9 | Confirm the sealed blob arrives and opens | PASS | PASS | PASS |
| 10 | Rehearse the demo (live, passkey, test key, offline) | PASS | PASS | PASS |
| 10b | Optional final act: Sign in with Nido | PASS | FAIL, then PASS | PASS |
| 11 | Teardown back to the snapshot | PASS | not run, then PASS | PASS |

**Step 10b failed once on #175, then passed.** The end-to-end run's last
check, signing in again after sign-out, started its next page load before
the sign-out redirect had finished, and the browser aborted it. That is a
timing race in the test, not in Sign in with Nido. #175 changes nothing in
the sign-in code. The fix waits for the redirect. It is in #150 and so in
#174 from `4fc8835a`, and #175 picks it up when #174 lands first. If step
10b fails this way in the morning, rerun the rehearsal.

The rehearsal also passes on its own on a fresh clone of each deploy
source: the kit (`7c548427`, steps 0 to 11) and the kit with Sign in with
Nido (`6daa7830`, steps 0 to 11 with 10b).

## 9. Incidents

- **Budget.** Spend could not be metered live. At about 02:25 the run
  assumed it was near the $150 mark and dropped to the main path plus one
  lane (an upstream re-cut); the research and messaging lanes stopped
  taking new work.
- **No merges.** Nothing was merged into `nido-inbox` overnight, because
  five checks already fail there (section 7). So you deploy from the kit's
  branch, and the merges wait for the review: #174 and #175 carry them,
  rehearsed in section 8.
- **A flaky check in the rehearsal.** Step 10b failed once on #175 from a
  timing race in the sign-in test (section 8). Fixed in #150 and #174.
