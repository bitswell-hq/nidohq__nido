// The gateway Worker under `wrangler dev`: the real email() handler, the
// built-in relay (Durable Objects) and the admin API, driven by the same
// end-to-end suite that checks the deployed Worker (`nido-inbox
// check-gateway`), plus a few HTTP-level checks.
//
// Run: npm test   (builds the wasm, then this file)

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const gatewayDir = resolve(here, "..");
const workspace = resolve(here, "../../../crates/nido-inbox");
const fixtures = join(workspace, "fixtures/eml");

const ADMIN_TOKEN = randomBytes(32).toString("hex");
const GATEWAY_KEY = randomBytes(32).toString("hex");

let wrangler;
let base;
let stateDir;

function freePort() {
  return new Promise((ok, fail) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => ok(port));
    });
    s.on("error", fail);
  });
}

async function waitForHealth(url, ms = 60_000) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    try {
      const r = await fetch(`${url}/health`);
      if (r.ok) return r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`wrangler dev did not answer at ${url}`);
}

function cli(args, env = {}) {
  return execFileSync(
    "cargo",
    ["run", "--quiet", "-p", "nido-inbox-cli", "--features", "test-stand-ins", "--", ...args],
    { cwd: workspace, env: { ...process.env, ...env }, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
  );
}

function sendLocal(to, raw, from = "sender@example.com") {
  const q = new URLSearchParams({ from, to });
  return fetch(`${base}/cdn-cgi/local/email?${q}`, { method: "POST", body: raw });
}

const mail = (to, extra = "") =>
  `From: sender@example.com\r\nTo: ${to}\r\nSubject: probe\r\nMessage-ID: <${randomBytes(8).toString("hex")}@example.com>\r\nDate: Thu, 17 Dec 2026 08:00:00 +0000\r\n\r\nhello${extra}\r\n`;

before(async () => {
  execFileSync("cargo", ["build", "--quiet", "-p", "nido-inbox-cli", "--features", "test-stand-ins"], {
    cwd: workspace,
    stdio: "inherit",
  });
  const port = await freePort();
  stateDir = mkdtempSync(join(tmpdir(), "nido-inbox-gateway-"));
  base = `http://127.0.0.1:${port}`;
  wrangler = spawn(
    join(gatewayDir, "node_modules/.bin/wrangler"),
    [
      "dev",
      "--ip", "127.0.0.1",
      "--port", String(port),
      "--persist-to", stateDir,
      "--var", `ADMIN_TOKEN:${ADMIN_TOKEN}`,
      "--var", `GATEWAY_KEY:${GATEWAY_KEY}`,
      "--show-interactive-dev-session=false",
    ],
    { cwd: gatewayDir, stdio: ["ignore", "ignore", "pipe"] },
  );
  wrangler.stderr.on("data", (d) => {
    if (process.env.GATEWAY_TEST_VERBOSE) process.stderr.write(d);
  });
  const health = await waitForHealth(base);
  assert.equal(health.ok, true);
});

after(() => {
  wrangler?.kill("SIGTERM");
  if (stateDir) rmSync(stateDir, { recursive: true, force: true });
});

test("the end-to-end suite passes: 10 .eml sealed, revoked alias bounces", () => {
  const out = cli(
    ["check-gateway", "--gateway", base, "--via", "local", "--eml-dir", fixtures],
    { NIDO_INBOX_ADMIN_TOKEN: ADMIN_TOKEN },
  );
  process.stdout.write(out);
  assert.match(out, /10\/10 stored blobs are sealed envelopes/);
  assert.match(out, /bounces/);
  assert.match(out, /gateway check passed/);
});

test("the replay path gives the same results", () => {
  const out = cli(["check-gateway", "--gateway", base, "--via", "replay"], {
    NIDO_INBOX_ADMIN_TOKEN: ADMIN_TOKEN,
  });
  assert.match(out, /gateway check passed/);
});

test("health reports the mail domain and the built-in relay", async () => {
  const h = await (await fetch(`${base}/health`)).json();
  assert.deepEqual(h, {
    ok: true,
    service: "nido-inbox-gateway",
    mail_domain: "mail.nido.fyi",
    relay: "built-in",
  });
});

test("mail for another domain or an unknown alias is rejected, identically", async () => {
  const foreign = await sendLocal("quiet-otter-42@nido.fyi", mail("quiet-otter-42@nido.fyi"));
  const unknown = await sendLocal("nobody-here-10@mail.nido.fyi", mail("nobody-here-10@mail.nido.fyi"));
  assert.equal(foreign.status, 400);
  assert.equal(unknown.status, 400);
  const a = await foreign.text();
  assert.equal(a, await unknown.text());
  assert.match(a, /5\.1\.1 Address does not exist/);
});

test("admin endpoints refuse a missing or wrong token", async () => {
  const none = await fetch(`${base}/v1/aliases`, { method: "POST", body: "{}" });
  assert.equal(none.status, 401);
  const wrong = await fetch(`${base}/v1/aliases/x`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${randomBytes(32).toString("hex")}` },
  });
  assert.equal(wrong.status, 401);
  const replay = await fetch(`${base}/v1/deliver?to=a@mail.nido.fyi`, { method: "POST", body: "x" });
  assert.equal(replay.status, 401);
});

test("relay reads need the mailbox's read token", async () => {
  const id = randomBytes(32).toString("hex");
  const noAuth = await fetch(`${base}/v1/mailboxes/${id}/messages?since=0`);
  assert.equal(noAuth.status, 401);
  const missing = await fetch(`${base}/v1/mailboxes/${id}/messages?since=0`, {
    headers: { authorization: `Bearer ${randomBytes(32).toString("hex")}` },
  });
  assert.equal(missing.status, 404);
});

test("an oversized message is rejected before it is read", async () => {
  // Make a route so size, not the address, decides.
  const id = randomBytes(32).toString("hex");
  const local = `big-test-${randomBytes(3).toString("hex")}`;
  const r = await fetch(`${base}/v1/aliases`, {
    method: "POST",
    headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
    body: JSON.stringify({ local, mailbox_id: id, public_key: randomBytes(32).toString("hex") }),
  });
  assert.equal(r.status, 201);
  const to = `${local}@mail.nido.fyi`;
  const big = await sendLocal(to, mail(to, "x".repeat(1_600_000)));
  assert.equal(big.status, 400);
  assert.match(await big.text(), /5\.3\.4/);
});
