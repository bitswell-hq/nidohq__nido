# Outbound mail from aliases, draft v0 (spec only)

Nothing here is built or deployed, and no DNS changes. This is the design
for letting a user **reply from an alias**, and later write first, without
the mail domain or `nido.fyi` (where passkeys live) ever carrying the risk.

## Goals

1. **Correspondents see the alias only.** A reply comes from the same alias
   the correspondent wrote to (up to domain, see below). They never see the
   user's name address, real address or IP.
2. **Abuse lands on a domain that can be burned.** If outbound mail is
   abused, the worst case is a blocklisted *sending* domain.
   - `nido.fyi` (passkey RP ID, the site) and `mail.nido.fyi` (receiving)
     are untouched.
   - The sending domain can be replaced without anyone's passkeys or inbound
     aliases changing.
3. **Nothing new is kept.** Outbound content is not stored or logged, as
   inbound plaintext is not.
4. **Revocation stays one switch.** Revoking an alias stops mail to it and
   mail from it in the same moment.

## Domains

| Domain | Role | Why separate |
|---|---|---|
| `nido.fyi` | site, passkey RP ID, accounts | must never be listed or spoofed |
| `mail.nido.fyi` | receive-only aliases (today) | inbound reputation; MX only, no sending |
| **`<send domain>`**, a different registrable domain, e.g. `nidomail.example` | replies and outbound mail | reputation and blocklists work per registrable domain |

- **Why not a subdomain of `nido.fyi`.**
  - Spamhaus DBL and similar lists act on the registrable domain, so a
    listing would hit `nido.fyi`.
  - DMARC's organizational domain would also be `nido.fyi`, whose policy
    then governs.
- **The twin address.** An alias that may send gets a twin on the send
  domain with the same local part: `quiet-otter-42@<send domain>`. The
  gateway routes both addresses to the same mailbox (one more Email Routing
  catch-all, the same Worker), so answers to a reply come home.
  The correspondent sees the domain change once, on the first reply. The
  alternative, signing as `mail.nido.fyi`, is what goal 2 rules out.
- **DNS on the send domain:**
  - **SPF:** the sending provider's include, then `-all`.
  - **DKIM:** a key per selector, rotated.
  - **DMARC:** `p=reject` with aggregate reports to a mailbox Nido reads.
  - **Also:** MTA-STS and TLS-RPT.
  - **No `A` record** beyond a page that explains the domain and gives the
    abuse address.

## The send path

```
app (has plaintext, composes) ──TLS──▶ Send Worker ──send_email binding──▶ recipient MX
                                  │
                                  ├─ checks: send grant, alias active, limits, headers
                                  └─ keeps: counters only
```

1. **The app composes the message.** It holds the decrypted original, so it
   knows the correspondent's address and the `Message-ID` to answer. It
   builds an RFC 5322 message:
   - `From: <alias local>@<send domain>`;
   - `To:` the correspondent;
   - `In-Reply-To` and `References`.

   It sets no `Date` time zone other than UTC, no `User-Agent` and no
   `X-Mailer`.
2. **The app calls the Send Worker.** It posts
   `POST /v1/send {alias, raw}` with `Authorization: Bearer <send token>`.
   The send token is per alias:
   `HMAC(root key, "nido-inbox/v1/send" ‖ mailbox id)`, derived like the
   read token. Its hash is registered when the alias is made sendable.
   In production, this check becomes a Perch grant for `send` on that alias,
   like the gateway's admin check.
3. **The Worker checks**, and refuses with a reason the app can show:
   - **Alias:** it is active, its twin is enabled, and the token matches.
   - **`From`:** exactly the alias twin. There is no other display name than
     the alias local part, and no `Sender`.
   - **Recipients:** at most 5 per message (Cloudflare allows 50).
   - **Size:** at most 10 MB.
   - **Limits** (below).
   - **Headers:** it strips `Bcc` and anything that names the client. It
     adds its own `Message-ID` on the send domain and the provider's
     `Received`.
4. **The Worker signs and sends.** It signs DKIM for the send domain and sends
   through the Email Sending `send_email` binding. Workers Paid with an
   onboarded sending domain may send to any recipient: 3,000 a month
   included, then $0.35 per 1,000. Cloudflare also enforces a per-account
   daily sending limit that grows with reputation, a suppression list, 50
   recipients and 25 MiB per message
   (https://developers.cloudflare.com/email-service/platform/pricing/ and
   https://developers.cloudflare.com/email-routing/limits/, read 2026-12-17).
5. **The Worker forgets the message.** It drops the plaintext when the call
   returns. What it keeps is listed under **Data**.

**What the Send Worker unavoidably sees:** the plaintext and the
correspondent's address. SMTP to third parties is plaintext unless the
correspondent uses PGP/S/MIME, which is out of scope. This is the one place
outbound mail is less private than inbound, and the app says so on the first
reply.

## Abuse model

| Threat | Control |
|---|---|
| **Spam from new accounts** (the main risk) | Reply-only by default: an alias may send only to addresses that wrote to it (next row). Writing first is an account-level feature, enabled after the account is 14 days old and has sent replies that drew no complaints, and capped per day. Account creation costs a passkey and an on-chain account, which a spammer pays per identity. |
| **Proving "they wrote to me"** without storing correspondents | On inbound delivery, the gateway stores `HMAC(correspondent key, alias ‖ lower(sender address))`, with a 90-day expiry. The correspondent key is a gateway secret, separate from the gateway key. On send, the Worker allows `To:` addresses whose tag exists for that alias. The operator holding the key can confirm a guessed pair, never list pairs, and tags die with the alias. |
| **Volume** | Per alias: 20 messages a day. Per account: 100 a day and 20 new correspondents a day. Per send domain: an alarm at the provider's daily limit. Counters are kept in a Durable Object keyed by account. |
| **Phishing and impersonation** | `From` is fixed to the alias, so it cannot be spoofed. Local parts are random `adjective-animal-NN`, so nothing looks like a brand. No display names. |
| **Bounces and complaints** | Hard bounces and spam complaints (feedback loops, DMARC reports) count against the alias. Two complaints, or more than 5% hard bounces, in 7 days suspend its sending, and the app tells the user why. Suppressed recipients are refused before sending. |
| **Abuse reports** | `abuse@<send domain>` reaches Nido. A report names a message, and the `Message-ID` maps to the alias through a 30-day keyed index, so Nido suspends that alias's sending without learning or revealing who owns it. A court order is the only path from an alias to an account, and the policy says so. |
| **A blocklisted send domain** | Keep a second, warmed send domain ready. Twins move to it by changing the gateway's routing, and inbound aliases on `mail.nido.fyi` are unaffected. This is the reason the domain is separate. |
| **A compromised account** | Sending uses the same passkey-unlocked root key as reading. A new device's first sends are capped harder for 24 hours. |
| **Content** | No content scanning by default, matching the inbound rule. URL-reputation checks on outbound links are the first thing to add if complaints rise. They would only refuse, never store. |

## Data the send path keeps

| Item | Where | How long |
|---|---|---|
| Send-token hash per sendable alias | gateway routing table, next to the route | until the alias is revoked |
| Correspondent tags `HMAC(key, alias ‖ sender)` | gateway | 90 days after the last inbound message from that sender |
| Counters (alias, account, day) | Send Worker Durable Object | 30 days |
| `Message-ID` → alias index (keyed) | Send Worker | 30 days, for abuse reports |
| Message content, recipients in clear | nowhere | not kept |

## Revocation and lifecycle

- **Revoking an alias:**
  - removes its route (inbound bounces, as today);
  - removes its twin route and its send-token hash, so sends fail at once;
  - deletes its correspondent tags.
- **Turning sending off for an alias** removes the twin and the token only.
- **A suspended alias** still receives mail. Only sending stops.

## What has to exist first

1. A send domain registered by Nido, with the DNS above and onboarded to
   Email Sending (Workers Paid).
2. The Send Worker and its Durable Object for counters.
3. Gateway changes:
   - a twin catch-all for the send domain;
   - send-token hashes;
   - correspondent tags at delivery.
4. App:
   - "Reply" from a message, with a first-reply notice that the reply leaves
     Nido in plaintext;
   - a per-alias "can send" switch.
5. Operations: the abuse mailbox, DMARC report reading, a spare send domain,
   and the suspension tooling.

## Open questions

- Should twins replace `mail.nido.fyi` entirely, so one domain receives and
  sends? That trades goal 2's isolation for a stable address.
- Is "wrote to this alias in the last 90 days" the right reply-only rule, or
  should a correspondent the user explicitly allows also count?
- Is a per-message user-presence check (a passkey tap per send) worth the
  friction, given sending is rate-limited anyway?
