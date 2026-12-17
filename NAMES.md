# Names: one shared mail domain, a name address, random aliases

A one-pager for deciding how inbox addresses are named.

## Proposal

Every account gets two kinds of address, both on **one shared mail domain**:

- **A name address**, `willem@<mail domain>`: chosen by the user, stable, the one
  they give to people.
- **Random aliases**, `quiet-otter-42@<mail domain>`: one per service or
  sign-up, generated, disposable. Revoking one makes new mail to it bounce,
  while mail already received stays readable. A revoked alias is a tombstone
  and is never reissued.

Both kinds route the same way: the gateway looks up the local part, seals the
message to that address's key, and stores only the sealed envelope. They differ
only in policy: who picks the local part, and what happens when it is given up.

**Never per-user domains** (no `willem.nido.fyi`):

- A per-user domain ties every alias to one person. Anyone holding two of
  your aliases sees they share a domain, which undoes the point of aliases.
- Each user would mean a DNS and Email Routing change in the zone at sign-up:
  MX and SPF records per user, the zone touched for every account.
- On Cloudflare a catch-all only works at the apex, so a per-user subdomain
  would still need one rule per address.
- One shared domain keeps one sending and receiving reputation, one set of
  records, one place to watch.

## Which domain

Today: `mail.nido.fyi`, a subdomain. Cloudflare gives subdomains **literal
rules only** (one routing rule per address, created through the API when the
alias is made), and a zone has a limit on the number of rules. That is fine
for a demo and wrong for production.

Recommended for production: **a dedicated registrable mail domain** (an apex
of its own, not `nido.fyi`). Its apex takes one catch-all rule to the gateway
Worker, so creating an alias touches no DNS and no Cloudflare configuration:
the Worker already rejects every address it does not know, with the same
`5.1.1` whether it never existed or was revoked. Keeping it off `nido.fyi`
also keeps the product domain's own mail and reputation separate.

## Local-part rules (as built)

- 1 to 64 characters of `a-z`, `0-9` and `-`, not starting or ending with `-`.
  Addresses are lowercased; anything else is rejected at the gateway.
- Random aliases are `adjective-animal-NN`: 64 adjectives × 64 animals × 90
  numbers, about 369,000 addresses.
- Revoked aliases are never reissued.

To decide for names: reserve the random-alias shape (`word-word-NN`) so a
chosen name can never look like a random alias, and reserve the role
addresses (`postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`,
`admin`, `support`, `noreply`, `root`).

## Open questions

1. **The production mail domain:** which name, and when is it registered and
   moved to Cloudflare?
2. **How many name addresses per account?** One, or several (for example one
   for work)? Free or paid?
3. **What is a name tied to?** The Nido account (its smart-account address),
   so it survives a new device and recovery, or the inbox key?
4. **Release and reuse:** when an account gives up a name, can anyone else
   ever take it? (Aliases: never. Proposed for names: never, or only after a
   long quarantine.)
5. **Look-alikes:** ASCII only (as built) rules out Unicode confusables. Do we
   also block near-duplicates such as `wi11em` against `willem`?
6. **Random alias space:** is about 369,000 enough, given tombstones are never
   reissued? A second number or a third word multiplies it.
7. **Should users choose alias words**, or only regenerate?
8. **Replying and sending from an address:** out of scope today. If it
   comes, it decides SPF, DKIM and DMARC for the mail domain, and whether a
   reply reveals the name address behind an alias.
9. **Display names:** does mail from an alias carry any name, or the alias
   only?
