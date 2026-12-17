// Sign in with Nido, end to end, in headless Chromium with a CTAP2 virtual
// authenticator standing in for the passkey.
//
//   node e2e/run.mjs [--artifacts <dir>]
//   node e2e/run.mjs --serve      # start everything and wait, for a live demo
//
// Starts the alias gateway, the provider under `wrangler dev`, and Demo
// Notes; makes a device with a test root key and an alias pool; then in the
// browser:
//   1. creates a Nido account with a passkey;
//   2. signs into Demo Notes with Nido (hidden alias, the default);
//   3. checks the welcome email arrived sealed and opens it on the device;
//   4. revokes Demo Notes in the Nido account page;
//   5. checks Demo Notes can no longer refresh and its next email bounces.
// Screenshots, logs and summary.json go to the artifacts directory.
//
// The gateway is the Email Worker (infra/inbox-gateway) under `wrangler dev`,
// and Demo Notes' mail goes in through its email() handler, as SMTP would.
// SIWN_GATEWAY=relay uses the relay's offline gateway mode instead, with mail
// through its replay endpoint.

import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRemoteJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { chromium } from "playwright-core";

const here = dirname(fileURLToPath(import.meta.url));
const provider = resolve(here, "..");
const repo = resolve(provider, "../..");
const inbox = join(repo, "crates/nido-inbox");
const notesDir = join(repo, "examples/demo-notes");
const gatewayDir = join(repo, "infra/inbox-gateway");
const gatewayKind = process.env.SIWN_GATEWAY ?? "worker";
if (!["worker", "relay"].includes(gatewayKind)) throw new Error("SIWN_GATEWAY is worker or relay");

const serve = process.argv.includes("--serve");
const argIdx = process.argv.indexOf("--artifacts");
const art = resolve(argIdx > 0 ? process.argv[argIdx + 1] : mkdtempSync(join(tmpdir(), "siwn-artifacts-")));
const work = mkdtempSync(join(tmpdir(), "siwn-work-"));
const logs = join(art, "logs");
mkdirSync(logs, { recursive: true });

const PROVIDER_PORT = Number(process.env.SIWN_PROVIDER_PORT ?? 18787);
const GATEWAY_PORT = Number(process.env.SIWN_GATEWAY_PORT ?? 18790);
const NOTES_PORT = Number(process.env.SIWN_NOTES_PORT ?? 13000);
const ISSUER = `http://localhost:${PROVIDER_PORT}`;
const GATEWAY = `http://127.0.0.1:${GATEWAY_PORT}`;
const NOTES = `http://localhost:${NOTES_PORT}`;
const DOMAIN = "mail.nido.fyi";

const checks = [];
const step = (msg) => console.log(`--- ${msg}`);
function check(name, ok, detail) {
  checks.push({ name, ok: !!ok, ...(detail === undefined ? {} : { detail }) });
  console.log(`${ok ? "ok  " : "FAIL"} ${name}`);
  if (!ok) throw new Error(`check failed: ${name}${detail ? ` (${JSON.stringify(detail)})` : ""}`);
}

const children = [];
function start(name, cmd, args, opts = {}) {
  const out = openSync(join(logs, `${name}.log`), "w");
  const child = spawn(cmd, args, { stdio: ["ignore", out, out], detached: true, ...opts });
  children.push(child);
  return child;
}
function stopAll() {
  for (const c of children) {
    try {
      process.kill(-c.pid, "SIGTERM");
    } catch {}
  }
}
process.on("exit", stopAll);
process.on("SIGINT", () => process.exit(130));

async function waitFor(url, what, timeoutMs = 90_000) {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    try {
      const r = await fetch(url);
      if (r.ok) return r;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`${what} did not come up at ${url} (see ${logs})`);
}

const device = (...args) =>
  execFileSync(join(inbox, "target/debug/nido-signin-device"), ["--home", join(work, "alice"), ...args], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });

let browser;
let ok = false;
try {
  step(`build the device (test-stand-ins) and the gateway (${gatewayKind})`);
  execFileSync(
    "cargo",
    ["build", "-q", "-p", "nido-inbox-relay", "-p", "nido-inbox-signin", "--features", "nido-inbox-relay/test-stand-ins,nido-inbox-signin/test-stand-ins"],
    { cwd: inbox, stdio: "inherit" },
  );
  if (gatewayKind === "worker") execFileSync("node", [join(gatewayDir, "scripts/build-wasm.mjs")], { stdio: "inherit" });

  step("test secrets");
  const secrets = join(work, "secrets");
  execFileSync("node", [join(provider, "scripts/dev-secrets.mjs"), secrets, `${NOTES}/callback`], { stdio: "inherit" });

  step("start the alias gateway, the provider and Demo Notes");
  const wrangler = join(provider, "node_modules/.bin/wrangler");
  const wranglerEnv = { ...process.env, WRANGLER_SEND_METRICS: "false", WRANGLER_HIDE_BANNER: "true", CI: "1" };
  const secret = (name) => readFileSync(join(secrets, name), "utf8").trim();
  let mailEnv;
  if (gatewayKind === "worker") {
    start("gateway", wrangler, [
      "dev",
      "--ip", "127.0.0.1",
      "--port", String(GATEWAY_PORT),
      "--inspector-port", "0",
      "--var", `ADMIN_TOKEN:${secret("gateway-admin-token")}`,
      "--var", `GATEWAY_KEY:${secret("gateway-key")}`,
      "--persist-to", join(work, "gateway-state"),
      "--show-interactive-dev-session=false",
    ], { cwd: gatewayDir, env: wranglerEnv });
    // Demo Notes holds no gateway credential: its mail enters like SMTP.
    mailEnv = { MAIL_LOCAL_EMAIL_URL: GATEWAY };
  } else {
    start("gateway", join(inbox, "target/debug/nido-inbox-relay"), [
      "--listen", `127.0.0.1:${GATEWAY_PORT}`,
      "--gateway",
      "--mail-domain", DOMAIN,
      "--state-file", join(work, "relay.json"),
      "--gateway-key-file", join(secrets, "gateway-key"),
      "--admin-token-file", join(secrets, "gateway-admin-token"),
    ]);
    mailEnv = { MAIL_GATEWAY_URL: GATEWAY, MAIL_GATEWAY_TOKEN_FILE: join(secrets, "gateway-admin-token") };
  }
  start("provider", wrangler, [
    "dev",
    "--ip", "127.0.0.1",
    "--port", String(PROVIDER_PORT),
    "--inspector-port", "0",
    "--env-file", join(secrets, "provider.secrets.env"),
    "--var", `ISSUER:${ISSUER}`,
    "--var", `GATEWAY_URL:${GATEWAY}`,
    "--var", `RELAY_URL:${GATEWAY}`,
    "--persist-to", join(work, "wrangler-state"),
    "--show-interactive-dev-session=false",
  ], { cwd: provider, env: wranglerEnv });
  start("demo-notes", "node", [join(notesDir, "server.mjs")], {
    env: {
      ...process.env,
      PORT: String(NOTES_PORT),
      NIDO_ISSUER: ISSUER,
      DEMO_NOTES_CLIENT: join(secrets, "demo-notes.json"),
      ...mailEnv,
    },
  });
  await waitFor(`${GATEWAY}/health`, "gateway");
  await waitFor(`${ISSUER}/health`, "provider");
  await waitFor(`${NOTES}/api/session`, "Demo Notes");

  step("provider metadata at the standard paths");
  const meta = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json();
  const keys = await (await fetch(`${ISSUER}/.well-known/jwks.json`)).json();
  writeFileSync(join(art, "openid-configuration.json"), JSON.stringify(meta, null, 2) + "\n");
  writeFileSync(join(art, "jwks.json"), JSON.stringify(keys, null, 2) + "\n");
  check("discovery: issuer matches", meta.issuer === ISSUER, meta.issuer);
  check("discovery: code flow, PKCE S256, pairwise, ES256",
    meta.response_types_supported.join() === "code" &&
      meta.code_challenge_methods_supported.join() === "S256" &&
      meta.subject_types_supported.join() === "pairwise" &&
      meta.id_token_signing_alg_values_supported.join() === "ES256");
  check("jwks: one P-256 key with a test- kid and no private part",
    keys.keys.length === 1 && keys.keys[0].crv === "P-256" && keys.keys[0].kid.startsWith("test-") && !("d" in keys.keys[0]));

  step("the user's device: test root key and an alias pool");
  device("init");
  const pool = device("pool", "--count", "6", "--mail-domain", DOMAIN);
  writeFileSync(join(work, "pool.json"), pool);

  if (serve) {
    console.log(`
Running. Stop with Ctrl-C.
  1. Create a Nido account: ${ISSUER}/register
     name: any; alias keys: paste ${join(work, "pool.json")}
  2. Demo Notes:            ${NOTES}
  3. Your Nido account:     ${ISSUER}/account
  Read the inbox:
     ${join(inbox, "target/debug/nido-signin-device")} --home ${join(work, "alice")} inbox --relay ${GATEWAY} --name-address <name>@${DOMAIN}
  Logs: ${logs}`);
    await new Promise(() => {});
  }

  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1000, height: 760 } });
  const page = await context.newPage();
  const browserLog = [];
  page.on("console", (m) => browserLog.push(`[${m.type()}] ${m.text()}`));
  page.on("pageerror", (e) => browserLog.push(`[pageerror] ${e.message}`));
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const shot = (name) => page.screenshot({ path: join(art, `${name}.png`), fullPage: true });

  step("create a Nido account with a passkey");
  await page.goto(`${ISSUER}/register`);
  await page.fill("#name", "alice");
  await page.fill("#pool", pool);
  await page.click("#register");
  await page.waitForSelector("#registered:not(.hidden)", { timeout: 15_000 });
  await shot("01-nido-register");
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  check("register: one resident passkey on the virtual authenticator", credentials.length === 1 && credentials[0].isResidentCredential);

  step("sign into Demo Notes with Nido");
  await page.goto(NOTES);
  await shot("02-demo-notes");
  await page.click("#sign-in-with-nido");
  await page.waitForURL(`${ISSUER}/authorize?**`);
  const authUrl = new URL(page.url());
  check("authorize request uses PKCE S256, state and nonce",
    authUrl.searchParams.get("code_challenge_method") === "S256" &&
      !!authUrl.searchParams.get("state") &&
      !!authUrl.searchParams.get("nonce"));
  await shot("03-nido-sign-in");
  await page.click("#signin-passkey");
  await page.waitForSelector("#consent:not(.hidden)");
  const aliasPreview = (await page.textContent("#alias-preview")).trim();
  check("consent: hidden alias is the default", await page.isChecked("#share-hidden"));
  check("consent: offers the name address too", (await page.textContent("#name-address")).trim() === `alice@${DOMAIN}`);
  await shot("04-nido-consent");
  await page.click("#consent-continue");
  await page.waitForURL(`${NOTES}/`);
  await page.waitForSelector("#user-email");
  await shot("05-demo-notes-signed-in");

  const session = await (await page.request.get(`${NOTES}/api/session`)).json();
  writeFileSync(join(art, "demo-notes-session.json"), JSON.stringify({ ...session, id_token: "(verified below)" }, null, 2) + "\n");
  const email = session.user.email;
  check("Demo Notes got the hidden alias, not the name address",
    email === aliasPreview && email.endsWith(`@${DOMAIN}`) && email !== `alice@${DOMAIN}` && session.user.hidden === true,
    { email, aliasPreview });

  step("ID token: ES256, signed by the key in the JWKS, pairwise sub");
  const header = decodeProtectedHeader(session.id_token);
  const { payload } = await jwtVerify(session.id_token, createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`)), {
    issuer: ISSUER,
    audience: "demo-notes",
    algorithms: ["ES256"],
  });
  writeFileSync(join(art, "id-token-claims.json"), JSON.stringify({ header, payload }, null, 2) + "\n");
  check("id token verifies against the JWKS", header.alg === "ES256" && header.kid === keys.keys[0].kid);
  check("id token: sub is the pairwise id Demo Notes shows", payload.sub === session.user.sub && /^[A-Za-z0-9_-]{43}$/.test(payload.sub));
  check("id token: email is the alias, nido_hidden_email true", payload.email === email && payload.nido_hidden_email === true);

  step("the welcome email lands sealed in the inbox");
  check("Demo Notes sent its welcome email through the gateway", session.welcome?.outcome === "delivered", session.welcome);
  const opened = JSON.parse(device("inbox", "--relay", GATEWAY, "--name-address", `alice@${DOMAIN}`));
  writeFileSync(join(art, "inbox-after-welcome.json"), JSON.stringify(opened, null, 2) + "\n");
  check("the relay holds it sealed: no subject or body in the stored blob",
    opened.length === 1 && opened[0].sealed_has_plaintext === false && opened[0].sealed_bytes > 0,
    opened.map((m) => ({ sealed_bytes: m.sealed_bytes, sealed_has_plaintext: m.sealed_has_plaintext })));
  check("device opens the welcome email with the alias key",
    opened.length === 1 && opened[0].subject === "Welcome to Demo Notes" && opened[0].sealed_for === email,
    opened.map((m) => ({ subject: m.subject, sealed_for: m.sealed_for })));

  step("Demo Notes refreshes while the grant stands");
  await page.click("#check-access");
  await page.waitForSelector("#result .ok");
  await shot("06-demo-notes-access-ok");
  check("refresh works before revocation", true);

  step("revoke Demo Notes in the Nido account");
  await page.goto(`${ISSUER}/account`);
  await page.click("#account-passkey");
  await page.waitForSelector("#apps:not(.hidden)");
  await page.waitForSelector("tr[data-grant] button.revoke");
  await shot("07-nido-account");
  await page.click("tr[data-grant] button.revoke");
  await page.waitForSelector("tr[data-grant] .status-revoked");
  await shot("08-nido-revoked");

  step("after revocation: refresh refused, next email bounces");
  await page.goto(NOTES);
  await page.click("#check-access");
  await page.waitForSelector("#result .bad");
  const refused = await page.textContent("#result");
  await shot("09-demo-notes-refresh-refused");
  check("refresh is refused with invalid_grant", refused.includes("invalid_grant"), refused);
  await page.evaluate(() => (document.getElementById("result").innerHTML = ""));
  await page.click("#send-mail");
  await page.waitForSelector("#result .bad");
  const bounced = await page.textContent("#result");
  await shot("10-demo-notes-mail-bounced");
  check("the next email to the alias bounces as no such address", bounced.includes("5.1.1"), bounced);
  const after = JSON.parse(device("inbox", "--relay", GATEWAY, "--name-address", `alice@${DOMAIN}`));
  check("nothing new reached the inbox", after.length === 1);

  step("signing in again is a new consent, not the old session");
  await page.goto(NOTES);
  // Sign-out posts /logout and then redirects to /. Wait for that redirect
  // (the page is already on /, so wait for the navigation, not the URL), or
  // the next navigation can be aborted by it or run before the logout.
  const signedOut = page.waitForEvent("framenavigated", (f) => f === page.mainFrame());
  await page.click("#sign-out");
  await signedOut;
  await page.waitForLoadState("load");
  await page.goto(`${NOTES}/login`);
  await page.waitForURL(`${ISSUER}/authorize?**`);
  await page.click("#signin-passkey");
  await page.waitForSelector("#consent:not(.hidden)");
  const nextPreview = (await page.textContent("#alias-preview")).trim();
  check("a fresh alias is offered; the revoked one is never reissued", nextPreview !== email && !nextPreview.includes("already shared"), nextPreview);
  await shot("11-nido-consent-again");

  writeFileSync(join(logs, "browser.log"), browserLog.join("\n") + "\n");
  ok = true;
} catch (e) {
  console.error(e);
  checks.push({ name: "run", ok: false, detail: String(e?.message ?? e) });
} finally {
  if (browser) await browser.close();
  stopAll();
  const summary = { ok, at: new Date().toISOString(), issuer: ISSUER, gateway: gatewayKind, checks };
  writeFileSync(join(art, "summary.json"), JSON.stringify(summary, null, 2) + "\n");
  console.log(`\n${ok ? "PASS" : "FAIL"}: ${checks.filter((c) => c.ok).length}/${checks.length} checks; artifacts in ${art}`);
  process.exit(ok ? 0 : 1);
}
