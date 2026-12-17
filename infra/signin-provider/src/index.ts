// Sign in with Nido: an OpenID Connect provider.
//
// Authorization code flow with PKCE (S256 only), ES256 ID tokens, pairwise
// subjects, discovery and JWKS at the standard paths. The user signs in with
// a passkey; at consent they choose a hidden alias (the default) or their
// name address, and the app gets a grant on their account. Revoking the
// grant switches off the alias at the gateway and refuses the app's refresh
// tokens. Spec: spec/sign-in-with-nido.md.

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";

import { ConfigError, findClient, loadConfig, sectorOf, type Client, type Config, type Env } from "./config";
import { randomToken, sha256Hex, timingSafeEqual } from "./crypto";
import { GatewayError, HttpAliasGateway, isValidLocal, parsePool, type AliasGateway } from "./gateway";
import { MockGrantChecker, type Grant, type GrantChecker } from "./grants";
import {
  ACCESS_TOKEN_TTL_SECS,
  CODE_TTL_SECS,
  REFRESH_TOKEN_TTL_SECS,
  discovery,
  isValidChallenge,
  jwks,
  pairwiseSub,
  pkceMatches,
  signIdToken,
} from "./oidc";
import { accountPage, errorPage, registerPage, signInPage } from "./pages";
export { ProviderState } from "./store";
import { Store, type Account, type AuthRequest, type CodeRecord, type TokenRecord } from "./store";

const CHALLENGE_TTL_SECS = 300;
const AUTH_REQUEST_TTL_SECS = 600;
const SESSION_TTL_SECS = 3600;

interface Ctx {
  config: Config;
  store: Store;
  grants: GrantChecker;
  gateway: AliasGateway;
  now: number;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly error: string,
    description: string,
  ) {
    super(description);
  }
}

const json = (body: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });

const html = (body: string, status = 200) =>
  new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });

function log(event: string, fields: Record<string, unknown> = {}) {
  console.log(JSON.stringify({ svc: "nido-signin", event, ...fields }));
}

async function readJson<T>(req: Request): Promise<T> {
  // Cookie-authenticated routes take JSON only, which a cross-site form
  // cannot send.
  if (!req.headers.get("content-type")?.startsWith("application/json")) {
    throw new HttpError(415, "invalid_request", "expected application/json");
  }
  return (await req.json()) as T;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    let config: Config;
    try {
      config = loadConfig(env);
    } catch (e) {
      if (e instanceof ConfigError) return json({ error: "server_error", error_description: e.message }, 503);
      throw e;
    }
    const store = new Store(env.PROVIDER_STATE.get(env.PROVIDER_STATE.idFromName("provider")));
    const ctx: Ctx = {
      config,
      store,
      grants: new MockGrantChecker(store),
      gateway: new HttpAliasGateway(config),
      now: Math.floor(Date.now() / 1000),
    };
    try {
      return await route(req, ctx);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.error, error_description: e.message }, e.status);
      if (e instanceof GatewayError) {
        log("gateway_error", { status: e.status });
        return json({ error: "temporarily_unavailable", error_description: "the mail gateway refused the change" }, 502);
      }
      log("internal_error", { message: String(e) });
      return json({ error: "server_error", error_description: "internal error" }, 500);
    }
  },
};

async function route(req: Request, ctx: Ctx): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const m = req.method;
  const t = ctx.config.testStandIns;

  if (m === "GET" && path === "/.well-known/openid-configuration") return json(discovery(ctx.config), 200, { "cache-control": "max-age=300" });
  if (m === "GET" && path === "/.well-known/jwks.json") return json(jwks(ctx.config), 200, { "cache-control": "max-age=300" });
  if (m === "GET" && path === "/health") return json({ ok: true, service: "nido-signin-provider", test_stand_ins: t });
  if (m === "GET" && path === "/authorize") return authorize(url, ctx);
  if (m === "POST" && path === "/passkey/options") return passkeyOptions(ctx);
  if (m === "POST" && path === "/authorize/passkey") return authorizePasskey(req, ctx);
  if (m === "POST" && path === "/authorize/consent") return authorizeConsent(req, ctx);
  if (m === "POST" && path === "/token") return token(req, ctx);
  if ((m === "GET" || m === "POST") && path === "/userinfo") return userinfo(req, ctx);
  if (m === "GET" && (path === "/" || path === "/account")) return html(accountPage(t));
  if (m === "POST" && path === "/account/login") return accountLogin(req, ctx);
  if (m === "GET" && path === "/account/apps") return accountApps(req, ctx);
  const revoke = path.match(/^\/account\/apps\/([A-Za-z0-9_-]+)\/revoke$/);
  if (m === "POST" && revoke) return accountRevoke(req, ctx, revoke[1]);
  if (m === "GET" && path === "/register") return html(registerPage(t, ctx.config.mailDomain));
  if (m === "POST" && path === "/register/options") return registerOptions(req, ctx);
  if (m === "POST" && path === "/register/verify") return registerVerify(req, ctx);
  return json({ error: "not_found" }, 404);
}

// ---------------------------------------------------------------- authorize

function redirectWith(redirectUri: string, params: Record<string, string | undefined>): Response {
  const u = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) u.searchParams.set(k, v);
  return Response.redirect(u.toString(), 302);
}

async function authorize(url: URL, ctx: Ctx): Promise<Response> {
  const q = url.searchParams;
  const t = ctx.config.testStandIns;
  const client = findClient(ctx.config, q.get("client_id"));
  if (!client) return html(errorPage("This app is not registered with Nido.", t), 400);
  const redirectUri = q.get("redirect_uri");
  if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
    return html(errorPage("This app asked to return somewhere it has not registered.", t), 400);
  }
  const state = q.get("state") ?? undefined;
  const fail = (error: string, description: string) =>
    redirectWith(redirectUri, { error, error_description: description, state });
  if (q.get("response_type") !== "code") return fail("unsupported_response_type", "only the code flow is supported");
  const scopes = (q.get("scope") ?? "").split(" ").filter(Boolean);
  if (!scopes.includes("openid")) return fail("invalid_scope", "scope must include openid");
  if (q.get("code_challenge_method") !== "S256" || !isValidChallenge(q.get("code_challenge"))) {
    return fail("invalid_request", "PKCE with S256 is required");
  }
  if (q.get("prompt") === "none") return fail("login_required", "Nido always asks for the passkey");
  if (q.has("request") || q.has("request_uri")) return fail("request_not_supported", "request objects are not supported");

  const requestId = randomToken(18);
  const ar: AuthRequest = {
    client_id: client.client_id,
    redirect_uri: redirectUri,
    scope: scopes.join(" "),
    state,
    nonce: q.get("nonce") ?? undefined,
    code_challenge: q.get("code_challenge")!,
  };
  await ctx.store.put(`authreq:${requestId}`, ar, AUTH_REQUEST_TTL_SECS);
  log("authorize", { client: client.client_id });
  return html(signInPage({ requestId, clientName: client.client_name, testStandIns: t }));
}

// ---------------------------------------------------------------- passkeys

async function passkeyOptions(ctx: Ctx): Promise<Response> {
  const options = await generateAuthenticationOptions({ rpID: ctx.config.rpId, userVerification: "required" });
  const challengeId = randomToken(18);
  await ctx.store.put(`challenge:${challengeId}`, options.challenge, CHALLENGE_TTL_SECS);
  return json({ challenge_id: challengeId, options });
}

/** Check a passkey assertion against the account that owns the credential. */
async function verifyPasskey(
  ctx: Ctx,
  body: { challenge_id?: string; response?: AuthenticationResponseJSON },
): Promise<Account> {
  const denied = () => new HttpError(401, "access_denied", "that passkey did not check out");
  if (!body.challenge_id || !body.response?.id) throw denied();
  const challenge = await ctx.store.take<string>(`challenge:${body.challenge_id}`);
  if (!challenge) throw new HttpError(400, "invalid_request", "the passkey challenge expired; try again");
  const accountId = await ctx.store.accountIdByCredential(body.response.id);
  const account = accountId ? await ctx.store.account(accountId) : null;
  const cred = account?.credentials.find((c) => c.id === body.response!.id);
  if (!account || !cred) throw denied();
  let verified;
  try {
    verified = await verifyAuthenticationResponse({
      response: body.response,
      expectedChallenge: challenge,
      expectedOrigin: ctx.config.origin,
      expectedRPID: ctx.config.rpId,
      requireUserVerification: true,
      credential: {
        id: cred.id,
        publicKey: isoBase64URL.toBuffer(cred.public_key),
        counter: cred.counter,
        transports: cred.transports,
      },
    });
  } catch {
    throw denied();
  }
  if (!verified.verified) throw denied();
  cred.counter = verified.authenticationInfo.newCounter;
  await ctx.store.saveAccount(account);
  return account;
}

function nameAddress(ctx: Ctx, account: Account) {
  return `${account.name}@${ctx.config.mailDomain}`;
}

async function authorizePasskey(req: Request, ctx: Ctx): Promise<Response> {
  const body = await readJson<{ request_id?: string; challenge_id?: string; response?: AuthenticationResponseJSON }>(req);
  const key = `authreq:${body.request_id}`;
  const ar = await ctx.store.get<AuthRequest>(key);
  if (!ar) throw new HttpError(400, "invalid_request", "this sign-in expired; go back to the app and start again");
  const account = await verifyPasskey(ctx, body);
  ar.account_id = account.id;
  ar.auth_time = ctx.now;
  await ctx.store.put(key, ar, AUTH_REQUEST_TTL_SECS);
  const existing = await ctx.grants.activeFor(account.id, ar.client_id);
  const next = account.pool[0];
  log("passkey_ok", { client: ar.client_id });
  return json({
    name_address: nameAddress(ctx, account),
    alias_preview: next ? `${next.local}@${ctx.config.mailDomain}` : null,
    existing_email: existing?.email ?? null,
  });
}

async function authorizeConsent(req: Request, ctx: Ctx): Promise<Response> {
  const body = await readJson<{ request_id?: string; share?: string }>(req);
  const ar = await ctx.store.take<AuthRequest>(`authreq:${body.request_id}`);
  if (!ar?.account_id || ar.auth_time === undefined) {
    throw new HttpError(400, "invalid_request", "this sign-in expired; go back to the app and start again");
  }
  const account = (await ctx.store.account(ar.account_id))!;
  const client = findClient(ctx.config, ar.client_id)!;
  let grant = await ctx.grants.activeFor(account.id, client.client_id);
  if (!grant) {
    const hidden = body.share !== "name";
    let email = nameAddress(ctx, account);
    let aliasLocal: string | null = null;
    if (hidden) {
      const entry = account.pool.shift();
      if (!entry) throw new HttpError(409, "temporarily_unavailable", "no alias keys left: open your Nido inbox to add more");
      email = await ctx.gateway.createAlias(entry.local, entry);
      aliasLocal = entry.local;
      await ctx.store.saveAccount(account);
    }
    grant = {
      id: randomToken(12),
      account_id: account.id,
      client_id: client.client_id,
      scope: ar.scope,
      email,
      alias_local: aliasLocal,
      status: "active",
      created_at: ctx.now,
    };
    await ctx.grants.create(grant);
    log("grant_created", { grant: grant.id, client: client.client_id, hidden_email: hidden });
  }
  const code = randomToken(32);
  const record: CodeRecord = {
    grant_id: grant.id,
    client_id: client.client_id,
    redirect_uri: ar.redirect_uri,
    code_challenge: ar.code_challenge,
    nonce: ar.nonce,
    auth_time: ar.auth_time,
  };
  await ctx.store.put(await Store.tokenKey("code", code), record, CODE_TTL_SECS);
  const to = new URL(ar.redirect_uri);
  to.searchParams.set("code", code);
  if (ar.state !== undefined) to.searchParams.set("state", ar.state);
  return json({ redirect_to: to.toString() });
}

// ---------------------------------------------------------------- token

async function authenticateClient(req: Request, form: URLSearchParams, ctx: Ctx): Promise<Client> {
  let id = form.get("client_id");
  let secret = form.get("client_secret");
  const auth = req.headers.get("authorization");
  if (auth?.startsWith("Basic ")) {
    const decoded = atob(auth.slice(6));
    const i = decoded.indexOf(":");
    id = decodeURIComponent(decoded.slice(0, i));
    secret = decodeURIComponent(decoded.slice(i + 1));
  }
  const client = findClient(ctx.config, id);
  if (!client || !secret || !timingSafeEqual(await sha256Hex(secret), client.client_secret_sha256)) {
    throw new HttpError(401, "invalid_client", "client authentication failed");
  }
  return client;
}

async function issueTokens(ctx: Ctx, client: Client, grant: Grant, authTime: number, nonce?: string) {
  const sub = await pairwiseSub(ctx.config, sectorOf(client), grant.account_id);
  const idToken = await signIdToken(ctx.config, {
    sub,
    clientId: client.client_id,
    email: grant.email,
    hiddenEmail: grant.alias_local !== null,
    authTime,
    nonce,
    now: ctx.now,
  });
  const accessToken = randomToken(32);
  const refreshToken = randomToken(32);
  const rec: TokenRecord = { grant_id: grant.id, client_id: client.client_id, auth_time: authTime };
  await ctx.store.put(await Store.tokenKey("access", accessToken), rec, ACCESS_TOKEN_TTL_SECS);
  await ctx.store.put(await Store.tokenKey("refresh", refreshToken), rec, REFRESH_TOKEN_TTL_SECS);
  return json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECS,
    refresh_token: refreshToken,
    id_token: idToken,
    scope: grant.scope,
  });
}

async function token(req: Request, ctx: Ctx): Promise<Response> {
  const form = new URLSearchParams(await req.text());
  const client = await authenticateClient(req, form, ctx);
  const grantType = form.get("grant_type");
  const invalidGrant = (why: string) => new HttpError(400, "invalid_grant", why);

  if (grantType === "authorization_code") {
    const code = form.get("code");
    const rec = code ? await ctx.store.take<CodeRecord>(await Store.tokenKey("code", code)) : null;
    if (!rec || rec.client_id !== client.client_id) throw invalidGrant("unknown or used code");
    if (rec.redirect_uri !== form.get("redirect_uri")) throw invalidGrant("redirect_uri does not match");
    if (!(await pkceMatches(form.get("code_verifier") ?? "", rec.code_challenge))) throw invalidGrant("PKCE verifier does not match");
    const grant = await ctx.grants.get(rec.grant_id);
    if (grant?.status !== "active") throw invalidGrant("the user stopped this app's access");
    log("token_code", { grant: grant.id, client: client.client_id });
    return issueTokens(ctx, client, grant, rec.auth_time, rec.nonce);
  }

  if (grantType === "refresh_token") {
    const rt = form.get("refresh_token");
    const key = rt ? await Store.tokenKey("refresh", rt) : null;
    const rec = key ? await ctx.store.get<TokenRecord>(key) : null;
    if (!rec || rec.client_id !== client.client_id) throw invalidGrant("unknown refresh token");
    const grant = await ctx.grants.get(rec.grant_id);
    if (grant?.status !== "active") {
      await ctx.store.delete(key!);
      log("refresh_refused", { grant: rec.grant_id, client: client.client_id, reason: "grant revoked" });
      throw invalidGrant("the user stopped this app's access");
    }
    // Rotate: the old refresh token is spent.
    await ctx.store.delete(key!);
    log("token_refresh", { grant: grant.id, client: client.client_id });
    return issueTokens(ctx, client, grant, rec.auth_time);
  }

  throw new HttpError(400, "unsupported_grant_type", "use authorization_code or refresh_token");
}

async function userinfo(req: Request, ctx: Ctx): Promise<Response> {
  const auth = req.headers.get("authorization");
  const at = auth?.startsWith("Bearer ") ? auth.slice(7).trim() : null;
  const rec = at ? await ctx.store.get<TokenRecord>(await Store.tokenKey("access", at)) : null;
  const grant = rec ? await ctx.grants.get(rec.grant_id) : null;
  if (!rec || grant?.status !== "active") {
    return json({ error: "invalid_token" }, 401, { "www-authenticate": 'Bearer error="invalid_token"' });
  }
  const client = findClient(ctx.config, rec.client_id)!;
  return json({
    sub: await pairwiseSub(ctx.config, sectorOf(client), grant.account_id),
    email: grant.email,
    email_verified: true,
    nido_hidden_email: grant.alias_local !== null,
  });
}

// ---------------------------------------------------------------- account

function sessionCookie(ctx: Ctx, value: string, maxAge: number) {
  const secure = ctx.config.origin.startsWith("https:") ? "; Secure" : "";
  return `nido_session=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

async function sessionAccount(req: Request, ctx: Ctx): Promise<Account> {
  const cookie = req.headers.get("cookie") ?? "";
  const sid = cookie.match(/(?:^|;\s*)nido_session=([A-Za-z0-9_-]+)/)?.[1];
  const accountId = sid ? await ctx.store.get<string>(await Store.tokenKey("session", sid)) : null;
  const account = accountId ? await ctx.store.account(accountId) : null;
  if (!account) throw new HttpError(401, "login_required", "sign in with your passkey first");
  return account;
}

async function accountLogin(req: Request, ctx: Ctx): Promise<Response> {
  const account = await verifyPasskey(ctx, await readJson(req));
  const sid = randomToken(32);
  await ctx.store.put(await Store.tokenKey("session", sid), account.id, SESSION_TTL_SECS);
  log("account_login", {});
  return json({ name: account.name }, 200, { "set-cookie": sessionCookie(ctx, sid, SESSION_TTL_SECS) });
}

async function accountApps(req: Request, ctx: Ctx): Promise<Response> {
  const account = await sessionAccount(req, ctx);
  const grants = await ctx.grants.list(account.id);
  return json({
    name: nameAddress(ctx, account),
    apps: grants.map((g) => ({
      grant_id: g.id,
      client_id: g.client_id,
      client_name: findClient(ctx.config, g.client_id)?.client_name ?? g.client_id,
      email: g.email,
      hidden_email: g.alias_local !== null,
      status: g.status,
      created_at: g.created_at,
      revoked_at: g.revoked_at ?? null,
    })),
  });
}

async function accountRevoke(req: Request, ctx: Ctx, grantId: string): Promise<Response> {
  const account = await sessionAccount(req, ctx);
  await readJson(req);
  const grant = await ctx.grants.get(grantId);
  if (!grant || grant.account_id !== account.id) throw new HttpError(404, "not_found", "no such app");
  // The grant goes first: from here the app's refresh tokens fail even if
  // the gateway is unreachable. Switching the alias off is idempotent, so a
  // retry finishes the job.
  await ctx.grants.revoke(grant.id, ctx.now);
  if (grant.alias_local) await ctx.gateway.revokeAlias(grant.alias_local);
  log("grant_revoked", { grant: grant.id, client: grant.client_id, alias_revoked: grant.alias_local !== null });
  return json({ status: "revoked" });
}

// ---------------------------------------------------------------- register

async function registerOptions(req: Request, ctx: Ctx): Promise<Response> {
  const { name } = await readJson<{ name?: string }>(req);
  if (!name || !isValidLocal(name)) throw new HttpError(400, "invalid_request", "a name is 1 to 64 of a-z, 0-9 and -");
  if (await ctx.store.accountIdByName(name)) throw new HttpError(409, "invalid_request", "that name is taken");
  const options = await generateRegistrationOptions({
    rpName: "Nido",
    rpID: ctx.config.rpId,
    userName: name,
    attestationType: "none",
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
  const challengeId = randomToken(18);
  await ctx.store.put(`register:${challengeId}`, { challenge: options.challenge, name }, CHALLENGE_TTL_SECS);
  return json({ challenge_id: challengeId, options });
}

async function registerVerify(req: Request, ctx: Ctx): Promise<Response> {
  const body = await readJson<{ challenge_id?: string; response?: RegistrationResponseJSON; pool?: unknown }>(req);
  const pending = await ctx.store.take<{ challenge: string; name: string }>(`register:${body.challenge_id}`);
  if (!pending || !body.response) throw new HttpError(400, "invalid_request", "registration expired; try again");
  if (await ctx.store.accountIdByName(pending.name)) throw new HttpError(409, "invalid_request", "that name is taken");
  let pool;
  try {
    pool = parsePool(body.pool, ctx.config.mailDomain);
  } catch (e) {
    throw new HttpError(400, "invalid_request", (e as Error).message);
  }
  let verified;
  try {
    verified = await verifyRegistrationResponse({
      response: body.response,
      expectedChallenge: pending.challenge,
      expectedOrigin: ctx.config.origin,
      expectedRPID: ctx.config.rpId,
      requireUserVerification: true,
    });
  } catch {
    throw new HttpError(400, "invalid_request", "the passkey could not be registered");
  }
  if (!verified.verified) throw new HttpError(400, "invalid_request", "the passkey could not be registered");
  const cred = verified.registrationInfo.credential;
  // The first pool entry carries the name address, so mail to it is sealed
  // to a key only the user's devices hold, like any alias.
  const nameEntry = pool.shift()!;
  const account: Account = {
    id: randomToken(16),
    name: pending.name,
    credentials: [
      { id: cred.id, public_key: isoBase64URL.fromBuffer(cred.publicKey), counter: cred.counter, transports: cred.transports },
    ],
    pool,
    created_at: ctx.now,
  };
  const address = await ctx.gateway.createAlias(pending.name, nameEntry);
  await ctx.store.saveAccount(account);
  await ctx.store.put(`name:${account.name}`, account.id);
  await ctx.store.put(`credential:${cred.id}`, account.id);
  log("account_created", { pool: pool.length });
  return json({ name_address: address });
}
