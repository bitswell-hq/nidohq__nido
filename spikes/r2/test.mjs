// The forwarding layer under `wrangler dev`, driven through the real email()
// handler (/cdn-cgi/local/email). Forwarded mail shows up in wrangler's log as
// "Email handler forwarded message with rcptTo: ..." (the local stand-in for
// the destination mailbox); sealed mail shows up on the gateway's relay.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ADMIN_TOKEN = randomBytes(32).toString("hex");
const GATEWAY_KEY = randomBytes(32).toString("hex");
const DOMAIN = "mail.nido.fyi";
const GMAIL = "willem.real@gmail.example";

let base, wrangler, stateDir;
let log = "";
const hex = (n = 32) => randomBytes(n).toString("hex");
const sha256 = (h) => createHash("sha256").update(Buffer.from(h, "hex")).digest("hex");

const freePort = () =>
  new Promise((ok, fail) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => ok(port));
    });
    s.on("error", fail);
  });

const admin = (path, init = {}) =>
  fetch(`${base}${path}`, { ...init, headers: { authorization: `Bearer ${ADMIN_TOKEN}`, "content-type": "application/json", ...(init.headers ?? {}) } });

const mail = (to) =>
  `From: shop@example.com\r\nTo: ${to}\r\nSubject: receipt ${hex(4)}\r\nMessage-ID: <${hex(8)}@example.com>\r\nDate: Thu, 17 Dec 2026 08:00:00 +0000\r\n\r\nthanks\r\n`;

async function send(to) {
  const q = new URLSearchParams({ from: "shop@example.com", to });
  const res = await fetch(`${base}/cdn-cgi/local/email?${q}`, { method: "POST", body: mail(to) });
  return res.text();
}

// An alias as the client makes one: a mailbox on the relay, a route on the gateway.
async function alias(local) {
  const mailbox = hex();
  const read = hex();
  const created = await admin("/v1/aliases", { method: "POST", body: JSON.stringify({ local, mailbox_id: mailbox, public_key: hex() }) });
  assert.equal(created.status, 201);
  const { write_token_hash } = await created.json();
  const reg = await fetch(`${base}/v1/mailboxes/${mailbox}`, {
    method: "PUT",
    body: JSON.stringify({ read_token_hash: sha256(read), write_token_hash }),
  });
  assert.equal(reg.status, 201);
  const messages = async () =>
    (await (await fetch(`${base}/v1/mailboxes/${mailbox}/messages?since=0`, { headers: { authorization: `Bearer ${read}` } })).json()).messages;
  return { address: `${local}@${DOMAIN}`, messages };
}

const forwardsTo = (rcpt) => new RegExp(`forwarded message with\\s+rcptTo: ${rcpt.replace(/[.]/g, "\\.")}`, "g");
const count = (re) => (log.match(re) ?? []).length;

before(async () => {
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  stateDir = mkdtempSync(join(tmpdir(), "nido-r2-"));
  wrangler = spawn(
    join(here, "node_modules/.bin/wrangler"),
    ["dev", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", stateDir, "--var", `ADMIN_TOKEN:${ADMIN_TOKEN}`, "--var", `GATEWAY_KEY:${GATEWAY_KEY}`],
    { cwd: here, env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false" }, stdio: ["ignore", "pipe", "pipe"] },
  );
  wrangler.stdout.on("data", (d) => (log += d));
  wrangler.stderr.on("data", (d) => (log += d));
  const until = Date.now() + 90_000;
  for (;;) {
    try {
      if ((await fetch(`${base}/health`)).ok) break;
    } catch {}
    if (Date.now() > until || wrangler.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
    await new Promise((r) => setTimeout(r, 300));
  }
});

after(() => {
  wrangler?.kill("SIGTERM");
  rmSync(stateDir, { recursive: true, force: true });
});

test("a forwarding alias goes to the user's inbox and nothing reaches the relay", async () => {
  const a = await alias("tidy-heron-17");
  const set = await admin("/v1/aliases/tidy-heron-17/forward", { method: "PUT", body: JSON.stringify({ to: GMAIL }) });
  assert.equal(set.status, 200);
  const before = count(forwardsTo(GMAIL));
  assert.match(await send(a.address), /successfully processed/);
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(count(forwardsTo(GMAIL)), before + 1, log.slice(-800));
  assert.match(log, /x-nido-alias: tidy-heron-17@mail\.nido\.fyi/);
  assert.deepEqual(await a.messages(), []);
});

test("an alias without forwarding is sealed exactly as before", async () => {
  const b = await alias("quiet-otter-42");
  const before = count(/forwarded message with/g);
  assert.match(await send(b.address), /successfully processed/);
  const msgs = await b.messages();
  assert.equal(msgs.length, 1);
  assert.equal(Buffer.from(msgs[0].blob, "base64").subarray(0, 4).toString(), "NIB1");
  assert.equal(count(/forwarded message with/g), before);
});

test("switching forwarding off returns the alias to sealing", async () => {
  const c = await alias("brave-lynx-23");
  await admin("/v1/aliases/brave-lynx-23/forward", { method: "PUT", body: JSON.stringify({ to: GMAIL }) });
  const off = await admin("/v1/aliases/brave-lynx-23/forward", { method: "DELETE" });
  assert.equal(off.status, 200);
  await send(c.address);
  assert.equal((await c.messages()).length, 1);
});

test("revoking a forwarding alias bounces its mail and forwards nothing", async () => {
  const d = await alias("calm-wren-55");
  await admin("/v1/aliases/calm-wren-55/forward", { method: "PUT", body: JSON.stringify({ to: GMAIL }) });
  assert.equal((await admin("/v1/aliases/calm-wren-55", { method: "DELETE" })).status, 200);
  const before = count(forwardsTo(GMAIL));
  assert.match(await send(d.address), /rejected email with the following reason: 5\.1\.1 Address does not exist/);
  assert.equal(count(forwardsTo(GMAIL)), before);
});

test("forwarding needs the admin credential, a live alias and one plain address", async () => {
  await alias("keen-moth-31");
  const noAuth = await fetch(`${base}/v1/aliases/keen-moth-31/forward`, { method: "PUT", body: JSON.stringify({ to: GMAIL }) });
  assert.equal(noAuth.status, 401);
  assert.equal((await admin("/v1/aliases/no-such-alias/forward", { method: "PUT", body: JSON.stringify({ to: GMAIL }) })).status, 404);
  for (const to of ["a@b.example, c@d.example", "Name <a@b.example>", "nobody", "x@y"]) {
    const r = await admin("/v1/aliases/keen-moth-31/forward", { method: "PUT", body: JSON.stringify({ to }) });
    assert.equal(r.status, 400, to);
  }
});
