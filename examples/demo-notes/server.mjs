// Demo Notes: a made-up third-party app for the Sign in with Nido demo.
//
// It knows nothing about Nido beyond an issuer URL and its client
// credentials: sign-in is the stock openid-client library doing the
// authorization code flow with PKCE against Nido's discovery document.
//
//   NIDO_ISSUER=http://localhost:8787 DEMO_NOTES_CLIENT=./demo-notes.json node server.mjs
//
// Mail: real apps send through SMTP to the mail domain, where Cloudflare
// Email Routing hands it to the gateway Worker's email() handler. Locally:
//   MAIL_LOCAL_EMAIL_URL     the gateway under `wrangler dev`: mail goes to
//                            its /cdn-cgi/local/email endpoint, which calls
//                            the same email() handler, with no credential;
//   MAIL_GATEWAY_URL (+ MAIL_GATEWAY_TOKEN_FILE)
//                            or the gateway's replay endpoint (the relay's
//                            offline gateway mode), with its admin token.

import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import * as oidc from "openid-client";

const port = Number(process.env.PORT ?? 3000);
const issuer = new URL(process.env.NIDO_ISSUER ?? "http://localhost:8787");
const creds = JSON.parse(readFileSync(process.env.DEMO_NOTES_CLIENT ?? "demo-notes.json", "utf8"));
const localEmail = process.env.MAIL_LOCAL_EMAIL_URL;
const mailGateway = process.env.MAIL_GATEWAY_URL;
const mailToken = process.env.MAIL_GATEWAY_TOKEN_FILE
  ? readFileSync(process.env.MAIL_GATEWAY_TOKEN_FILE, "utf8").trim()
  : undefined;

const log = (event, fields = {}) => console.log(JSON.stringify({ svc: "demo-notes", event, ...fields }));

let configPromise;
function config() {
  // Discovery: the only thing Demo Notes knows about Nido is its issuer URL.
  configPromise ??= oidc.discovery(issuer, creds.client_id, undefined, oidc.ClientSecretBasic(creds.client_secret), {
    // Local run over plain http on localhost.
    execute: issuer.protocol === "http:" ? [oidc.allowInsecureRequests] : [],
  });
  return configPromise;
}

/** sid -> pending login or signed-in session. */
const sessions = new Map();
/** Pairwise subjects Demo Notes has already welcomed. */
const welcomed = new Set();

function sid(req) {
  return req.headers.cookie?.match(/(?:^|;\s*)dn_sid=([A-Za-z0-9_-]+)/)?.[1];
}

function newSid(res) {
  const id = randomBytes(18).toString("base64url");
  res.setHeader("set-cookie", `dn_sid=${id}; Path=/; HttpOnly; SameSite=Lax`);
  return id;
}

const FROM = "hello@demo-notes.example";
const WORKER_REJECTED = "Worker rejected email with the following reason: ";

async function sendMail(to, subject, text) {
  const eml = [
    `From: Demo Notes <${FROM}>`,
    `To: ${to}`,
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${randomBytes(9).toString("hex")}@demo-notes.example>`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "",
    text,
    "",
  ].join("\r\n");
  let result;
  if (localEmail) {
    const q = new URLSearchParams({ from: FROM, to });
    const resp = await fetch(`${localEmail}/cdn-cgi/local/email?${q}`, { method: "POST", body: eml });
    const body = await resp.text();
    if (resp.ok) result = { outcome: "delivered" };
    else if (body.startsWith(WORKER_REJECTED)) result = { outcome: "rejected", reason: body.slice(WORKER_REJECTED.length).trim() };
    else result = { outcome: "error", reason: `HTTP ${resp.status}` };
  } else if (mailGateway && mailToken) {
    const resp = await fetch(`${mailGateway}/v1/deliver?to=${encodeURIComponent(to)}`, {
      method: "POST",
      headers: { authorization: `Bearer ${mailToken}`, "content-type": "message/rfc822" },
      body: eml,
    });
    result = await resp.json();
  } else {
    result = { outcome: "not_sent", reason: "no mail route configured" };
  }
  log("mail_sent", { subject, outcome: result.outcome, reason: result.reason });
  return result;
}

const STYLE = `
*{box-sizing:border-box}body{margin:0;font:16px/1.5 Georgia,"Iowan Old Style",serif;background:#fffbea;color:#2b2a26}
header{display:flex;justify-content:space-between;align-items:center;padding:16px 28px;border-bottom:2px solid #2b2a26;background:#ffe9a8}
header strong{font-size:22px}.fiction{font:12px system-ui,sans-serif;color:#6b5f3a}
main{max-width:620px;margin:40px auto;padding:0 18px}
.siwn{display:inline-flex;align-items:center;gap:10px;background:#111;color:#fff;border:0;border-radius:10px;padding:13px 22px;font:600 16px system-ui,sans-serif;cursor:pointer;text-decoration:none}
.siwn .mark{width:22px;height:22px;border-radius:6px;background:#b4532a;display:grid;place-items:center;font-size:13px}
.panel{background:#fff;border:2px solid #2b2a26;border-radius:6px;padding:18px 20px;margin:18px 0;box-shadow:4px 4px 0 #2b2a26}
.k{font:13px system-ui,sans-serif;color:#6b5f3a}.v{font:14px ui-monospace,monospace;word-break:break-all}
.note{border-left:4px solid #f0b400;padding:6px 12px;margin:10px 0;background:#fffdf3}
button.plain{font:600 14px system-ui,sans-serif;padding:9px 14px;border:2px solid #2b2a26;border-radius:6px;background:#fff;cursor:pointer;margin-right:8px}
.ok{color:#166534;font-weight:700}.bad{color:#9b1c1c;font-weight:700}
#result{font:14px system-ui,sans-serif;margin-top:12px;min-height:1.2em}
`;

function page(body, script = "") {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Demo Notes</title><style>${STYLE}</style></head><body>
<header><div><strong>Demo Notes</strong><div class="fiction">A made-up app for the Sign in with Nido demo. Not a real product.</div></div></header>
<main>${body}</main><script>${script}</script></body></html>`;
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function home(s) {
  if (!s?.user) {
    return page(`
<h1>Your notes, anywhere.</h1>
<p>Sign in to keep your notes in sync. No password needed.</p>
<a class="siwn" id="sign-in-with-nido" href="/login"><span class="mark">N</span>Sign in with Nido</a>
${s?.flash ? `<p class="bad" id="flash">${esc(s.flash)}</p>` : ""}`);
  }
  const u = s.user;
  return page(
    `
<h1>Welcome back</h1>
<div class="panel" id="account">
  <div class="k">Signed in with Nido as</div>
  <div class="v" id="user-email">${esc(u.email)}</div>
  <div class="k" style="margin-top:8px">${u.hidden ? "A hidden alias: Nido forwards it, sealed, to your inbox." : "Your Nido name address."}</div>
  <div class="k" style="margin-top:10px">Your Demo Notes user id</div>
  <div class="v" id="user-sub">${esc(u.sub)}</div>
  <div class="k" style="margin-top:10px">Welcome email</div>
  <div class="v" id="welcome-status">${esc(s.welcome?.outcome ?? "not sent")}</div>
</div>
<div class="panel">
  <div class="note">Buy oat milk</div><div class="note">Draft the meeting agenda</div><div class="note">Call the plumber</div>
</div>
<button class="plain" id="check-access">Check access with Nido</button>
<button class="plain" id="send-mail">Email me my notes</button>
<button class="plain" id="sign-out">Sign out</button>
<div id="result"></div>`,
    `
const out = document.getElementById('result');
const call = async (path) => (await fetch(path, { method: 'POST' })).json();
document.getElementById('check-access').onclick = async () => {
  const r = await call('/session/refresh');
  out.innerHTML = r.ok ? '<span class="ok">Nido says: still signed in.</span>'
    : '<span class="bad">Nido refused: ' + r.error + '. This app can no longer use your account.</span>';
};
document.getElementById('send-mail').onclick = async () => {
  const r = await call('/mail/send');
  out.innerHTML = r.outcome === 'delivered' ? '<span class="ok">Email delivered to ' + r.to + '</span>'
    : '<span class="bad">Email bounced: ' + (r.reason || r.outcome) + '</span>';
};
document.getElementById('sign-out').onclick = async () => { await call('/logout'); location.href = '/'; };`,
  );
}

function send(res, status, type, body, headers = {}) {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store", ...headers });
  res.end(body);
}

const sendJson = (res, body, status = 200) => send(res, status, "application/json", JSON.stringify(body));

async function handle(req, res) {
  const url = new URL(req.url, `http://localhost:${port}`);
  const id = sid(req);
  const s = id ? sessions.get(id) : undefined;

  if (req.method === "GET" && url.pathname === "/") return send(res, 200, "text/html; charset=utf-8", home(s));

  if (req.method === "GET" && url.pathname === "/login") {
    const cfg = await config();
    const codeVerifier = oidc.randomPKCECodeVerifier();
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const sessionId = newSid(res);
    sessions.set(sessionId, { pending: { codeVerifier, state, nonce } });
    const to = oidc.buildAuthorizationUrl(cfg, {
      redirect_uri: creds.redirect_uri,
      scope: "openid email offline_access",
      code_challenge: await oidc.calculatePKCECodeChallenge(codeVerifier),
      code_challenge_method: "S256",
      state,
      nonce,
    });
    log("login_redirect", {});
    res.writeHead(302, { location: to.href });
    return res.end();
  }

  if (req.method === "GET" && url.pathname === "/callback") {
    if (!s?.pending) return send(res, 400, "text/plain", "no sign-in in progress");
    const cfg = await config();
    try {
      const tokens = await oidc.authorizationCodeGrant(cfg, url, {
        pkceCodeVerifier: s.pending.codeVerifier,
        expectedState: s.pending.state,
        expectedNonce: s.pending.nonce,
        idTokenExpected: true,
      });
      const claims = tokens.claims();
      s.pending = undefined;
      s.tokens = { refresh_token: tokens.refresh_token, access_token: tokens.access_token };
      s.user = { sub: claims.sub, email: claims.email, hidden: claims.nido_hidden_email === true };
      s.idToken = tokens.id_token;
      log("signed_in", { hidden_email: s.user.hidden });
      if (!welcomed.has(claims.sub)) {
        welcomed.add(claims.sub);
        s.welcome = await sendMail(
          claims.email,
          "Welcome to Demo Notes",
          "Thanks for signing up. Your notes are ready whenever you are.\r\n\r\n- The Demo Notes team",
        );
      }
    } catch (e) {
      log("sign_in_failed", { error: e.error ?? e.message });
      sessions.set(id, { flash: `Sign-in failed: ${e.error ?? e.message}` });
    }
    res.writeHead(302, { location: "/" });
    return res.end();
  }

  if (req.method === "POST" && url.pathname === "/session/refresh") {
    if (!s?.tokens) return sendJson(res, { ok: false, error: "not signed in" });
    try {
      const cfg = await config();
      const tokens = await oidc.refreshTokenGrant(cfg, s.tokens.refresh_token);
      s.tokens = { refresh_token: tokens.refresh_token, access_token: tokens.access_token };
      log("refresh_ok", {});
      return sendJson(res, { ok: true, email: tokens.claims()?.email });
    } catch (e) {
      const error = e.error ?? e.message;
      log("refresh_failed", { error });
      // Nido says no: this app's session is over.
      s.tokens = undefined;
      return sendJson(res, { ok: false, error });
    }
  }

  if (req.method === "POST" && url.pathname === "/mail/send") {
    if (!s?.user) return sendJson(res, { outcome: "not_sent", reason: "not signed in" });
    const r = await sendMail(s.user.email, "Your notes", "Buy oat milk\r\nDraft the meeting agenda\r\nCall the plumber\r\n");
    return sendJson(res, { ...r, to: s.user.email });
  }

  if (req.method === "POST" && url.pathname === "/logout") {
    if (id) sessions.delete(id);
    return sendJson(res, { ok: true });
  }

  if (req.method === "GET" && url.pathname === "/api/session") {
    return sendJson(res, {
      signed_in: !!s?.user,
      has_tokens: !!s?.tokens,
      user: s?.user ?? null,
      // The raw ID token, so a test can check its signature against Nido's JWKS.
      id_token: s?.idToken ?? null,
      welcome: s?.welcome ?? null,
    });
  }

  send(res, 404, "text/plain", "not found");
}

createServer((req, res) =>
  handle(req, res).catch((e) => {
    log("error", { message: e.message });
    send(res, 500, "text/plain", "internal error");
  }),
).listen(port, "127.0.0.1", () => log("listening", { url: `http://localhost:${port}`, issuer: issuer.href }));
