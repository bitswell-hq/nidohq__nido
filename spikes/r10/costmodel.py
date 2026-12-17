#!/usr/bin/env python3
"""Yearly cost of running Nido inbox mail for N users.

Stdlib only. Every price is a published list price, cited with the URL and the
date it was read; every usage figure is an assumption, named and editable with
--set KEY=VALUE. The model prices one steady month and multiplies by twelve.

    python3 spikes/r10/costmodel.py                     # base case, Markdown
    python3 spikes/r10/costmodel.py --set mails_per_day=100
    python3 spikes/r10/costmodel.py --json
"""

import argparse
import json
import math
import sys

READ_ON = "2026-12-17"

# Published prices. Paid plan unless noted. "incl" is the monthly allowance the
# plan includes before the per-unit price applies.
PRICES = {
    "workers_plan_usd_month": 5.00,
    "workers_requests_incl": 10_000_000,
    "workers_usd_per_m_requests": 0.30,
    "workers_cpu_ms_incl": 30_000_000,
    "workers_usd_per_m_cpu_ms": 0.02,
    "do_requests_incl": 1_000_000,
    "do_usd_per_m_requests": 0.15,
    "do_gb_s_incl": 400_000,
    "do_usd_per_m_gb_s": 12.50,
    "do_rows_written_incl": 50_000_000,
    "do_usd_per_m_rows_written": 1.00,
    "do_sql_gb_incl": 5,
    "do_usd_per_gb_month": 0.20,
    # R2 Standard. $0.0185 applies to subscriptions started on or after
    # 2027-01-01 (and to older ones from 2027-03-15); the model uses it.
    "r2_gb_incl": 10,
    "r2_usd_per_gb_month": 0.0185,
    "r2_class_a_incl": 1_000_000,
    "r2_usd_per_m_class_a": 4.50,
    "r2_class_b_incl": 10_000_000,
    "r2_usd_per_m_class_b": 0.36,
    # Inbound Email Routing is unlimited on every plan; its Worker is billed
    # as Workers requests and CPU.
    "email_routing_usd": 0.0,
    "xlm_usd": 0.116517,
    "stroops_per_xlm": 10_000_000,
}

SOURCES = [
    ("Workers requests, CPU; KV", "https://developers.cloudflare.com/workers/platform/pricing/"),
    ("Durable Objects requests, duration, SQLite storage", "https://developers.cloudflare.com/durable-objects/platform/pricing/"),
    ("R2 storage and operations", "https://developers.cloudflare.com/r2/pricing/"),
    ("Email Routing inbound: unlimited; Worker billed as Workers", "https://developers.cloudflare.com/email-service/platform/pricing/"),
    ("Email Routing inbound size limit 25 MiB", "https://developers.cloudflare.com/email-routing/limits/"),
    ("Stellar inclusion fee 100 stroops minimum; rent model", "https://developers.stellar.org/docs/learn/fundamentals/fees-resource-limits-metering"),
    ("XLM/USD 0.116517 (CoinGecko simple price, last_updated_at 1797486923)", "https://api.coingecko.com/api/v3/simple/price?ids=stellar&vs_currencies=usd"),
    ("Enrollment at mainnet settings, 11,434,621 stroops, of it 11,384,682 rent", "research/email-recovery/eval/README.md (this repo, commit b8d68579)"),
]

# Usage assumptions per user. Each is a guess to argue with, not a measurement,
# except where it says "measured".
ASSUMPTIONS = {
    # Mail that reaches the gateway for one user's name and aliases, per day.
    "mails_per_day": 20,
    # Average sealed message size in KB (plaintext size plus well under 1 KB
    # of HPKE overhead). Attachments push the mean up; 75 KB is a common
    # industry figure for an average email.
    "mail_kb": 75,
    # CPU per gateway invocation: MIME read, alias lookup, HPKE seal.
    "gateway_cpu_ms": 10,
    # CPU per client API request (fetch, ack, poll).
    "api_cpu_ms": 1,
    # Durable Object requests per inbound mail: alias check + index append.
    "do_requests_per_mail_in": 1,
    # SQLite rows written per inbound mail (index row, counter) and per ack.
    "do_rows_per_mail_in": 2,
    "do_rows_per_ack": 1,
    # Wall time a Durable Object is active per request, in seconds, billed
    # at 128 MB. Hibernation keeps idle connections off the meter.
    "do_active_s_per_request": 0.05,
    "do_memory_gb": 0.128,
    # Index bytes kept per stored mail in the Durable Object.
    "do_index_bytes_per_mail": 200,
    # Client sync: requests per day that find nothing new (push wakes the
    # client for real mail; this is the background check).
    "polls_per_day": 24,
    # Retention. "relay": the relay deletes on ack, holding a mail for
    # dwell_days on average (45-day cap). "archive": the user keeps sealed
    # mail on the server; year-one storage averages half a year's mail.
    "retention": "relay",
    "dwell_days": 1.0,
    # Where sealed bodies live. "r2": one R2 object per mail. "do": inline in
    # the mailbox Durable Object's SQLite (a row holds up to 2 MB; larger mail
    # would still go to R2, ignored here).
    "blob_store": "r2",
    # Chain: Nido already creates the account; the inbox adds nothing on
    # chain per mail. Measured enrollment and its rent, see SOURCES.
    "enroll_stroops": 11_434_621,
    "enroll_rent_stroops": 11_384_682,
    # Ledgers the enrollment's rent buys at minimum (mainnet's minimum
    # persistent lifetime) and ledgers in a year at 5-second closes.
    "rent_ledgers_bought": 2_073_600,
    "ledgers_per_year": 6_307_200,
    # Share of users who sign up in the year (pay enrollment), the rest renew.
    "new_user_share": 1.0,
}

DAYS_PER_MONTH = 30


def billed(units, included, usd_per_million):
    """Cost of units over an allowance, at a per-million price."""
    over = max(0.0, units - included)
    return math.ceil(over / 1_000_000) * usd_per_million if over else 0.0


def month(users, a, p):
    """Monthly usage and cost for one deployment serving `users`."""
    mails = users * a["mails_per_day"] * DAYS_PER_MONTH
    polls = users * a["polls_per_day"] * DAYS_PER_MONTH
    # Gateway invocation per mail; per mail the client also fetches and acks.
    worker_requests = mails + 2 * mails + polls
    worker_cpu_ms = mails * a["gateway_cpu_ms"] + (2 * mails + polls) * a["api_cpu_ms"]
    do_requests = mails * a["do_requests_per_mail_in"] + mails + polls  # in, ack, poll
    do_gb_s = do_requests * a["do_active_s_per_request"] * a["do_memory_gb"]
    do_rows = mails * (a["do_rows_per_mail_in"] + a["do_rows_per_ack"])
    r2_class_a = mails  # PutObject
    r2_class_b = mails  # GetObject; DeleteObject is free
    if a["blob_store"] == "do":
        r2_class_a = r2_class_b = 0
    elif a["blob_store"] != "r2":
        raise SystemExit(f"blob_store must be r2 or do, not {a['blob_store']!r}")

    gb_per_mail = a["mail_kb"] / 1_000_000
    if a["retention"] == "relay":
        stored_mails = users * a["mails_per_day"] * a["dwell_days"]
    elif a["retention"] == "archive":
        stored_mails = users * a["mails_per_day"] * 365 / 2
    else:
        raise SystemExit(f"retention must be relay or archive, not {a['retention']!r}")
    r2_gb = stored_mails * gb_per_mail
    do_sql_gb = stored_mails * a["do_index_bytes_per_mail"] / 1e9
    if a["blob_store"] == "do":
        do_sql_gb += r2_gb
        r2_gb = 0.0

    cost = {
        "workers_plan": p["workers_plan_usd_month"],
        "workers_requests": billed(worker_requests, p["workers_requests_incl"], p["workers_usd_per_m_requests"]),
        "workers_cpu": billed(worker_cpu_ms, p["workers_cpu_ms_incl"], p["workers_usd_per_m_cpu_ms"]),
        "do_requests": billed(do_requests, p["do_requests_incl"], p["do_usd_per_m_requests"]),
        "do_duration": billed(do_gb_s, p["do_gb_s_incl"], p["do_usd_per_m_gb_s"]),
        "do_rows": billed(do_rows, p["do_rows_written_incl"], p["do_usd_per_m_rows_written"]),
        "do_storage": max(0.0, math.ceil(do_sql_gb) - p["do_sql_gb_incl"]) * p["do_usd_per_gb_month"],
        "r2_storage": max(0.0, math.ceil(r2_gb) - p["r2_gb_incl"]) * p["r2_usd_per_gb_month"],
        "r2_class_a": billed(r2_class_a, p["r2_class_a_incl"], p["r2_usd_per_m_class_a"]),
        "r2_class_b": billed(r2_class_b, p["r2_class_b_incl"], p["r2_usd_per_m_class_b"]),
        "email_routing": p["email_routing_usd"],
    }
    usage = {
        "mails": mails,
        "worker_requests": worker_requests,
        "worker_cpu_ms": worker_cpu_ms,
        "do_requests": do_requests,
        "do_gb_s": do_gb_s,
        "r2_gb": r2_gb,
    }
    return usage, cost


def chain_year(users, a, p):
    """Stellar cost per year: enrollment for new users, rent for the rest."""
    rent_per_ledger = a["enroll_rent_stroops"] / a["rent_ledgers_bought"]
    renew_stroops = rent_per_ledger * a["ledgers_per_year"]
    stroops = users * (a["new_user_share"] * a["enroll_stroops"] + (1 - a["new_user_share"]) * renew_stroops)
    return stroops / p["stroops_per_xlm"] * p["xlm_usd"], renew_stroops


def model(users, a, p):
    usage, cost = month(users, a, p)
    mail_year = 12 * sum(cost.values())
    chain_usd, renew_stroops = chain_year(users, a, p)
    return {
        "users": users,
        "mail_usd_year": mail_year,
        "mail_usd_per_user_year": mail_year / users,
        "chain_usd_year": chain_usd,
        "renew_stroops_per_user_year": renew_stroops,
        "monthly_cost": cost,
        "monthly_usage": usage,
    }


def parse_set(pairs, a):
    out = dict(a)
    for pair in pairs:
        key, _, value = pair.partition("=")
        if key not in out:
            raise SystemExit(f"unknown assumption {key!r}; known: {', '.join(out)}")
        out[key] = type(out[key])(value) if not isinstance(out[key], str) else value
    return out


def money(x):
    return f"${x:,.0f}" if x >= 100 else f"${x:,.2f}"


def markdown(rows, a):
    lines = [
        f"Assumptions: {a['mails_per_day']} mails/user/day, {a['mail_kb']} KB each, "
        f"bodies in {a['blob_store']}, retention {a['retention']}"
        + (f" ({a['dwell_days']} day dwell)" if a["retention"] == "relay" else "")
        + f", {a['polls_per_day']} empty polls/user/day. Prices read {READ_ON}.",
        "",
        "| Users | Mail infra / year | Per user / year | Largest line (monthly) | Chain, year one (all new) | Chain rent / user / year after |",
        "| ---: | ---: | ---: | --- | ---: | ---: |",
    ]
    for r in rows:
        top = max(r["monthly_cost"].items(), key=lambda kv: kv[1])
        renew_usd = r["renew_stroops_per_user_year"] / PRICES["stroops_per_xlm"] * PRICES["xlm_usd"]
        lines.append(
            f"| {r['users']:,} | {money(r['mail_usd_year'])} | {money(r['mail_usd_per_user_year'])} "
            f"| {top[0]} {money(top[1])} | {money(r['chain_usd_year'])} | {money(renew_usd)} |"
        )
    return "\n".join(lines)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--users", default="1000,100000,1000000")
    ap.add_argument("--set", action="append", default=[], metavar="KEY=VALUE")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    a = parse_set(args.set, ASSUMPTIONS)
    rows = [model(int(n), a, PRICES) for n in args.users.split(",")]
    if args.json:
        print(json.dumps({"read_on": READ_ON, "assumptions": a, "prices": PRICES, "rows": rows}, indent=2))
    else:
        print(markdown(rows, a))
        print()
        for label, url in SOURCES:
            print(f"- {label}: {url}")


if __name__ == "__main__":
    main(sys.argv[1:])
