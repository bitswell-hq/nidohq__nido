// R14: sign in to a Matrix homeserver (Synapse) with Sign in with Nido.
//
//   R14_SSH=user@docker-host [R14_SSH_KEY=~/.ssh/key] node spikes/r14/run.mjs [--artifacts <dir>]
//
// The provider and the alias gateway run here under `wrangler dev` and the
// relay's gateway mode, exactly as infra/signin-provider/e2e/run.mjs starts
// them. Synapse runs in Docker on R14_SSH's host, bound to its loopback; one
// SSH session forwards Synapse to this machine (-L) and the provider to that
// one (-R), so every URL is http://localhost:<port> on both sides. A headless
// Chromium with a virtual passkey does what a person would: create a Nido
// account, then "Continue with Nido" on the homeserver's login.
//
// Everything is a labelled test value (TEST_STAND_INS=1 on the provider,
// fresh secrets per run). Nothing is deployed; the container and its files
// are removed at the end.

import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createWriteStream, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "../..");
const providerDir = join(repo, "infra/signin-provider");
const inbox = join(repo, "crates/nido-inbox");
const { chromium } = createRequire(join(providerDir, "package.json"))("playwright-core");

const HOST = process.env.R14_SSH;
if (!HOST) {
  console.error("set R14_SSH=user@host: a machine with Docker that can pull matrixdotorg/synapse");
  process.exit(2);
}
const KEY = process.env.R14_SSH_KEY ?? join(homedir(), ".ssh/id_ed25519");
const IMAGE = process.env.R14_SYNAPSE_IMAGE ?? "matrixdotorg/synapse:v1.167.0";
const PROVIDER_PORT = 28787;
const GATEWAY_PORT = 28790;
const SYNAPSE_PORT = 28008;
const APP_PORT = 28099; // where the Matrix "client" wants to land after SSO
const ISSUER = `http://localhost:${PROVIDER_PORT}`;
const GATEWAY = `http://127.0.0.1:${GATEWAY_PORT}`;
const HS = `http://localhost:${SYNAPSE_PORT}`;
const APP = `http://localhost:${APP_PORT}/done`;
const DOMAIN = "mail.nido.fyi";
const CLIENT_ID = "matrix-localhost";

const argIdx = process.argv.indexOf("--artifacts");
const art = resolve(argIdx > 0 ? process.argv[argIdx + 1] : mkdtempSync(join(tmpdir(), "r14-artifacts-")));
const work = mkdtempSync(join(tmpdir(), "r14-work-"));
const logs = join(art, "logs");
mkdirSync(logs, { recursive: true });
const remoteDir = `nido-r14-${randomBytes(4).toString("hex")}`;
const container = remoteDir;

const checks = [];
const observations = {};
const step = (m) => console.log(`--- ${m}`);
function check(name, ok, detail) {
  checks.push({ name, ok: !!ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? `: ${typeof detail === "string" ? detail : JSON.stringify(detail)}` : ""}`);
}

const children = [];
function start(name, cmd, args, opts = {}) {
  const out = createWriteStream(join(logs, `${name}.log`));
  const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], detached: true, ...opts });
  child.stdout.pipe(out);
  child.stderr.pipe(out);
  children.push(child);
  return child;
}
const sshArgs = ["-i", KEY, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"];
const ssh = (cmd, input) =>
  execFileSync("ssh", [...sshArgs, HOST, cmd], { encoding: "utf8", input, stdio: ["pipe", "pipe", "pipe"] });

async function waitFor(url, what, ms = 120_000) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    try {
      if ((await fetch(url)).ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`${what} did not come up at ${url} (see ${logs})`);
}

const mx = async (method, path, token, body) => {
  const res = await fetch(`${HS}/_matrix/client/v3${path}`, {
    method,
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body ? { "content-type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json().catch(() => null) };
};

let browser;
let remoteStarted = false;
try {
  step("build the device and the relay's gateway mode (test-stand-ins)");
  // One package per build: with both -p at once, cargo can skip the device
  // binary (its required feature does not reach it).
  for (const pkg of ["nido-inbox-relay", "nido-inbox-signin"]) {
    execFileSync("cargo", ["build", "-q", "-p", pkg, "--features", "test-stand-ins"], { cwd: inbox, stdio: "inherit" });
  }

  step("test secrets, with the homeserver registered as an app");
  const secrets = join(work, "secrets");
  execFileSync("node", [join(providerDir, "scripts/dev-secrets.mjs"), secrets], { stdio: "inherit" });
  const clientSecret = randomBytes(24).toString("base64url");
  const envFile = join(secrets, "provider.secrets.env");
  const env = readFileSync(envFile, "utf8").replace(/^CLIENTS='(.*)'$/m, (_, json) => {
    const clients = JSON.parse(json);
    clients.push({
      client_id: CLIENT_ID,
      client_name: "Matrix homeserver (localhost)",
      redirect_uris: [`${HS}/_synapse/client/oidc/callback`],
      client_secret_sha256: createHash("sha256").update(clientSecret).digest("hex"),
    });
    return `CLIENTS='${JSON.stringify(clients)}'`;
  });
  writeFileSync(envFile, env, { mode: 0o600 });

  step("start the alias gateway and the provider");
  const secret = (n) => join(secrets, n);
  start("gateway", join(inbox, "target/debug/nido-inbox-relay"), [
    "--listen", `127.0.0.1:${GATEWAY_PORT}`, "--gateway", "--mail-domain", DOMAIN,
    "--state-file", join(work, "relay.json"),
    "--gateway-key-file", secret("gateway-key"), "--admin-token-file", secret("gateway-admin-token"),
  ]);
  start("provider", join(providerDir, "node_modules/.bin/wrangler"), [
    "dev", "--ip", "127.0.0.1", "--port", String(PROVIDER_PORT), "--inspector-port", "0",
    "--env-file", envFile, "--var", `ISSUER:${ISSUER}`, "--var", `GATEWAY_URL:${GATEWAY}`, "--var", `RELAY_URL:${GATEWAY}`,
    "--persist-to", join(work, "wrangler-state"), "--show-interactive-dev-session=false",
  ], { cwd: providerDir, env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "1" } });
  await waitFor(`${GATEWAY}/health`, "gateway");
  await waitFor(`${ISSUER}/health`, "provider");

  step(`Synapse (${IMAGE}) on the Docker host, loopback only`);
  const uid = ssh("id -u").trim();
  const gid = ssh("id -g").trim();
  const config = readFileSync(join(here, "homeserver.yaml.tmpl"), "utf8")
    .replaceAll("@@SYNAPSE_PORT@@", String(SYNAPSE_PORT))
    .replaceAll("@@ISSUER@@", ISSUER)
    .replaceAll("@@CLIENT_ID@@", CLIENT_ID)
    .replaceAll("@@CLIENT_SECRET@@", clientSecret)
    .replaceAll("@@MACAROON_SECRET@@", randomBytes(32).toString("hex"))
    .replaceAll("@@FORM_SECRET@@", randomBytes(32).toString("hex"));
  ssh(`mkdir -m 700 ~/${remoteDir} && cat > ~/${remoteDir}/homeserver.yaml && chmod 600 ~/${remoteDir}/homeserver.yaml`, config);
  remoteStarted = true;
  const docker = `docker run --user ${uid}:${gid} -v "$HOME/${remoteDir}:/data" --entrypoint python`;
  ssh(`${docker} --rm ${IMAGE} -m synapse.app.homeserver -c /data/homeserver.yaml --generate-keys`);
  ssh(`${docker} -d --name ${container} --network host ${IMAGE} -m synapse.app.homeserver -c /data/homeserver.yaml`);

  step("forward Synapse here and the provider there");
  start("tunnel", "ssh", [
    ...sshArgs, "-N", "-o", "ExitOnForwardFailure=yes",
    "-L", `${SYNAPSE_PORT}:127.0.0.1:${SYNAPSE_PORT}`, "-R", `${PROVIDER_PORT}:127.0.0.1:${PROVIDER_PORT}`, HOST,
  ]);
  await waitFor(`${HS}/health`, "Synapse");

  step("the homeserver offers Nido and nothing else");
  const flows = await mx("GET", "/login");
  writeFileSync(join(art, "login-flows.json"), JSON.stringify(flows.body, null, 2) + "\n");
  const sso = flows.body.flows.find((f) => f.type === "m.login.sso");
  check("login flows: SSO with one identity provider, oidc-nido",
    sso?.identity_providers?.length === 1 && sso.identity_providers[0].id === "oidc-nido", sso?.identity_providers);
  check("login flows: no password login", !flows.body.flows.some((f) => f.type === "m.login.password"));

  step("the user's device: test root key and an alias pool");
  const device = (...a) =>
    execFileSync(join(inbox, "target/debug/nido-signin-device"), ["--home", join(work, "alice"), ...a], { encoding: "utf8" });
  device("init");
  const pool = device("pool", "--count", "6", "--mail-domain", DOMAIN);

  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1000, height: 760 } });
  // The Matrix client's landing page: capture the loginToken, serve nothing.
  await context.route(`http://localhost:${APP_PORT}/**`, (r) => r.fulfill({ status: 200, body: "client landing page" }));
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  const shot = (n) => page.screenshot({ path: join(art, `${n}.png`), fullPage: true });

  step("create a Nido account with a passkey");
  await page.goto(`${ISSUER}/register`);
  await page.fill("#name", "alice");
  await page.fill("#pool", pool);
  await page.click("#register");
  await page.waitForSelector("#registered:not(.hidden)", { timeout: 15_000 });
  await shot("01-nido-register");

  // One "Continue with Nido" from the homeserver's SSO redirect to a Matrix
  // access token, as a Matrix client does it.
  async function matrixLogin(tag) {
    await page.goto(`${HS}/_matrix/client/v3/login/sso/redirect/oidc-nido?redirectUrl=${encodeURIComponent(APP)}`);
    await page.waitForURL(`${ISSUER}/authorize?**`);
    await shot(`${tag}-a-nido-authorize`);
    await page.click("#signin-passkey");
    await page.waitForSelector("#consent:not(.hidden)");
    await shot(`${tag}-b-nido-consent`);
    // The hidden alias is the first address on the consent card.
    const offeredAlias = await page.evaluate(() => {
      const walk = document.createTreeWalker(document.querySelector("#consent"), NodeFilter.SHOW_TEXT);
      for (let n = walk.nextNode(); n; n = walk.nextNode()) {
        const s = n.textContent.trim();
        if (/^[a-z0-9-]+@mail\.nido\.fyi$/.test(s)) return s;
      }
      return null;
    });
    await page.click("#consent-continue");
    await page.waitForURL((u) => u.href.startsWith(APP) || u.href.startsWith(`${HS}/_synapse/`), { timeout: 30_000 });
    if (!page.url().startsWith(APP)) {
      await shot(`${tag}-c-synapse-continue`);
      await page.locator('a[href*="loginToken"]').first().click();
      await page.waitForURL(`${APP}?**`);
    }
    const loginToken = new URL(page.url()).searchParams.get("loginToken");
    const login = await mx("POST", "/login", null, { type: "m.login.token", token: loginToken });
    return { loginToken, offeredAlias, ...login };
  }

  step("sign in to the homeserver with Nido");
  const first = await matrixLogin("02");
  check("login: Synapse issued a login token after the Nido redirect", !!first.loginToken);
  check("login: m.login.token gave an access token", first.status === 200 && !!first.body.access_token, first.body?.user_id);
  const userId = first.body.user_id;
  const whoami = await mx("GET", "/account/whoami", first.body.access_token);
  check("whoami: the token is the new Matrix user", whoami.status === 200 && whoami.body.user_id === userId, whoami.body);
  const threepids = await mx("GET", "/account/3pid", first.body.access_token);
  const email = threepids.body?.threepids?.find((t) => t.medium === "email")?.address;
  check("the Matrix user's email is the hidden alias", !!email && email.endsWith(`@${DOMAIN}`), email);
  check("the Matrix id is the alias's local part, not the Nido name",
    !!email && userId === `@${email.split("@")[0]}:localhost` && !userId.includes("alice"), userId);

  step("a second sign-in reaches the same Matrix user");
  const second = await matrixLogin("03");
  check("second login: same user, new device",
    second.body.user_id === userId && second.body.device_id !== first.body.device_id, second.body.user_id);

  step("revoke the homeserver in the Nido account page");
  await page.goto(`${ISSUER}/account`);
  await page.click("#account-passkey");
  await page.waitForSelector("tr[data-grant] button.revoke");
  await shot("04-nido-account");
  await page.click("tr[data-grant] button.revoke");
  await page.waitForSelector("tr[data-grant] .status-revoked");
  await shot("05-nido-revoked");
  const after = await mx("GET", "/account/whoami", first.body.access_token);
  observations.matrix_session_after_revoke = after.status;
  console.log(`observed: the Matrix session after revocation answers HTTP ${after.status}`);
  try {
    const third = await matrixLogin("06");
    const pids = await mx("GET", "/account/3pid", third.body?.access_token);
    observations.login_after_revoke = {
      status: third.status,
      user_id: third.body?.user_id,
      alias_offered: third.offeredAlias,
      matrix_emails: pids.body?.threepids?.map((t) => t.address),
    };
  } catch (e) {
    observations.login_after_revoke = { error: String(e.message).split("\n")[0] };
  }
  console.log(`observed: signing in again after revocation: ${JSON.stringify(observations.login_after_revoke)}`);
} catch (e) {
  check("run completed", false, String(e.stack ?? e));
} finally {
  await browser?.close().catch(() => {});
  if (remoteStarted) {
    try {
      writeFileSync(join(logs, "synapse.log"), ssh(`docker logs ${container} 2>&1 | tail -n 400`));
    } catch {}
    try {
      ssh(`docker rm -f ${container} >/dev/null 2>&1; rm -rf ~/${remoteDir}`);
    } catch (e) {
      console.error(`cleanup on the Docker host failed: ${e.message}`);
    }
  }
  for (const c of children) {
    try {
      process.kill(-c.pid, "SIGTERM");
    } catch {}
  }
  const failed = checks.filter((c) => !c.ok).length;
  writeFileSync(join(art, "summary.json"), JSON.stringify({ image: IMAGE, checks, observations }, null, 2) + "\n");
  console.log(`\n${checks.length - failed}/${checks.length} checks passed; artifacts in ${art}`);
  process.exit(failed ? 1 : 0);
}
