// A local stand-in for the slice of Cloudflare's API the inbox scripts use,
// so the deploy and teardown can be rehearsed without touching the account.
//
//   node scripts/lib/mock-cloudflare.mjs --zone-file ZONE.json --state STATE.json --port N
//
// ZONE.json is the starting DNS (an array of records). STATE.json is written
// after every call, holding the zone, the routing rules, the Workers, every
// call made, and "violations": any change to a record that was in ZONE.json.
// GET /__mock/state returns the same. Behaviour follows Cloudflare's
// documented API: enabling Email Routing on a name adds its MX and SPF records,
// and disabling it removes them.

import { createServer } from "node:http";
import { readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";

const arg = (name) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
};
const zoneFile = arg("zone-file");
const stateFile = arg("state");
const port = Number(arg("port") ?? 0);
const zoneId = arg("zone-id") ?? "0123456789abcdef0123456789abcdef";
const accountId = arg("account-id") ?? "fedcba9876543210fedcba9876543210";

const initial = JSON.parse(readFileSync(zoneFile, "utf8"));
const original = new Map(initial.map((r) => [r.id, JSON.stringify(r)]));
const state = {
  zone_id: zoneId,
  account_id: accountId,
  dns_records: initial.map((r) => ({ ...r })),
  email_routing: [],
  rules: [],
  workers: [],
  calls: [],
  violations: [],
};
const save = () => writeFileSync(stateFile, JSON.stringify(state, null, 2));
save();

const id = () => randomBytes(16).toString("hex");
const ok = (result, extra = {}) => ({ success: true, errors: [], messages: [], result, ...extra });
const err = (code, message) => ({ success: false, errors: [{ code, message }], messages: [], result: null });

function touchExisting(recordId, what) {
  if (original.has(recordId)) state.violations.push(`${what} pre-existing record ${recordId}`);
}

function routingRecords(name) {
  return [
    { type: "MX", name, content: "route1.mx.cloudflare.net", priority: 13 },
    { type: "MX", name, content: "route2.mx.cloudflare.net", priority: 86 },
    { type: "MX", name, content: "route3.mx.cloudflare.net", priority: 24 },
    { type: "TXT", name, content: '"v=spf1 include:_spf.mx.cloudflare.net ~all"', priority: null },
  ].map((r) => ({ id: id(), ttl: 1, proxied: false, ...r, managed_by: "email_routing" }));
}

async function body(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? JSON.parse(text) : {};
}

async function route(req, url) {
  const path = url.pathname.replace(/^\/client\/v4/, "");
  const m = req.method;
  const z = `/zones/${zoneId}`;

  if (m === "GET" && path === "/user/tokens/verify") return [200, ok({ id: "mock", status: "active" })];

  if (m === "GET" && path === `${z}/dns_records`) {
    const per = Number(url.searchParams.get("per_page") ?? 100);
    const page = Number(url.searchParams.get("page") ?? 1);
    const all = state.dns_records.map(({ managed_by, ...r }) => r);
    const slice = all.slice((page - 1) * per, page * per);
    return [200, ok(slice, { result_info: { page, per_page: per, count: slice.length, total_count: all.length, total_pages: Math.max(1, Math.ceil(all.length / per)) } })];
  }
  let mm;
  if (m === "DELETE" && (mm = path.match(new RegExp(`^${z}/dns_records/([^/]+)$`)))) {
    const i = state.dns_records.findIndex((r) => r.id === mm[1]);
    if (i < 0) return [404, err(81044, "Record does not exist.")];
    touchExisting(mm[1], "deleted");
    state.dns_records.splice(i, 1);
    return [200, ok({ id: mm[1] })];
  }
  if ((m === "PUT" || m === "PATCH") && (mm = path.match(new RegExp(`^${z}/dns_records/([^/]+)$`)))) {
    touchExisting(mm[1], "changed");
    const r = state.dns_records.find((x) => x.id === mm[1]);
    if (!r) return [404, err(81044, "Record does not exist.")];
    Object.assign(r, await body(req));
    return [200, ok(r)];
  }

  if (path === `${z}/email/routing/dns`) {
    if (m === "GET") return [200, ok(state.email_routing)];
    const { name } = await body(req);
    if (m === "POST") {
      if (!state.email_routing.includes(name)) {
        state.email_routing.push(name);
        state.dns_records.push(...routingRecords(name));
      }
      return [200, ok({ name, enabled: true })];
    }
    if (m === "DELETE") {
      state.email_routing = state.email_routing.filter((n) => n !== name);
      state.dns_records = state.dns_records.filter((r) => {
        const managed = r.managed_by === "email_routing" && r.name === name;
        if (managed) touchExisting(r.id, "deleted");
        return !managed;
      });
      return [200, ok({ name, enabled: false })];
    }
  }

  if (path === `${z}/email/routing/rules`) {
    if (m === "GET") {
      const per = Number(url.searchParams.get("per_page") ?? 20);
      const page = Number(url.searchParams.get("page") ?? 1);
      return [200, ok(state.rules.slice((page - 1) * per, page * per))];
    }
    if (m === "POST") {
      const b = await body(req);
      const tag = id();
      const rule = { id: tag, tag, priority: 0, enabled: true, ...b };
      state.rules.push(rule);
      return [200, ok(rule)];
    }
  }
  if (m === "DELETE" && (mm = path.match(new RegExp(`^${z}/email/routing/rules/([^/]+)$`)))) {
    const i = state.rules.findIndex((r) => r.id === mm[1]);
    if (i < 0) return [404, err(2020, "Rule not found")];
    state.rules.splice(i, 1);
    return [200, ok({ id: mm[1] })];
  }

  if ((mm = path.match(new RegExp(`^/accounts/${accountId}/workers/scripts/([^/]+)$`)))) {
    if (m === "PUT") {
      if (!state.workers.includes(mm[1])) state.workers.push(mm[1]);
      return [200, ok({ id: mm[1] })];
    }
    if (m === "DELETE") {
      if (!state.workers.includes(mm[1])) return [404, err(10007, "Worker not found")];
      state.workers = state.workers.filter((w) => w !== mm[1]);
      return [200, ok(null)];
    }
  }

  return [404, err(7003, `mock: no route for ${m} ${path}`)];
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://mock");
  if (url.pathname === "/__mock/state") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify(state));
  }
  let status;
  let payload;
  if (!(req.headers.authorization ?? "").startsWith("Bearer ")) {
    [status, payload] = [403, err(10000, "Authentication error")];
  } else {
    try {
      [status, payload] = await route(req, url);
    } catch (e) {
      [status, payload] = [500, err(500, String(e))];
    }
  }
  state.calls.push(`${req.method} ${url.pathname}${url.search} -> ${status}`);
  save();
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(payload));
});

server.listen(port, "127.0.0.1", () => {
  console.log(`mock cloudflare on http://127.0.0.1:${server.address().port}/client/v4`);
});
