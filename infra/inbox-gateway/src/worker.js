// nido-inbox-gateway: the Email Worker for the shared mail domain.
//
// Each inbound message is sealed to its alias's public key the moment it
// arrives and stored as ciphertext in the alias's mailbox. Unknown and revoked
// aliases are rejected with the same answer. The Worker also serves the relay
// API (spec/inbox-relay.md) so clients can fetch sealed mail, and an admin API
// to create and revoke aliases and to replay a message for a live check.
//
// Storage is one Durable Object class, InboxStore: one instance holds the
// routing table (alias -> mailbox id + public key, nothing else), and one
// instance per mailbox holds its sealed messages.

import { DurableObject } from "cloudflare:workers";
import { parseRecipient, seal, tokenHash, tokenMatches, writeToken } from "./core.js";

const RETENTION_SECS = 45 * 24 * 60 * 60;
const MAX_MAIL_BYTES = 1_500_000;
const MAX_BLOB_BYTES = 2 * 1024 * 1024;
const NO_SUCH_ADDRESS = "5.1.1 Address does not exist";
const TOO_LARGE = "5.3.4 Message too big for this address";

const now = () => Math.floor(Date.now() / 1000);
const HEX64 = /^[0-9a-f]{64}$/;

function json(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

const errorStatus = { unauthorized: 401, not_found: 404, conflict: 409, too_large: 413 };

function fail(code, message = code) {
  return json(errorStatus[code] ?? 400, { error: message });
}

function base64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

function bearer(request) {
  const h = request.headers.get("authorization") ?? "";
  return h.startsWith("Bearer ") ? h.slice(7).trim() : null;
}

function routesStore(env) {
  return env.INBOX.get(env.INBOX.idFromName("routes"));
}

function mailboxStore(env, mailboxId) {
  return env.INBOX.get(env.INBOX.idFromName(`mailbox:${mailboxId}`));
}

function configured(env) {
  return HEX64.test(env.ADMIN_TOKEN ?? "") && /^[0-9a-f]{64,}$/.test(env.GATEWAY_KEY ?? "");
}

async function isAdmin(env, request) {
  const presented = bearer(request);
  if (!presented || !configured(env)) return false;
  return tokenMatches(await tokenHash(env.ADMIN_TOKEN), presented);
}

function log(event) {
  // Never log senders, subjects or bodies: the alias's local part and the
  // outcome only.
  console.log(JSON.stringify(event));
}

/**
 * The one delivery path, for inbound email and for /v1/deliver replays.
 * Returns {outcome: "delivered", seq} or {outcome: "rejected", reason}.
 */
async function deliver(env, recipient, raw) {
  const rejected = (reason, local) => {
    log({ event: "deliver", alias: local ?? null, outcome: "rejected", reason });
    return { outcome: "rejected", reason };
  };
  const parsed = await parseRecipient(recipient, env.MAIL_DOMAIN);
  if (!parsed.address) return rejected(parsed.reason);
  const local = parsed.address.split("@")[0];
  const route = await routesStore(env).lookup(local);
  if (!route || route.status !== "active") return rejected(NO_SUCH_ADDRESS, local);

  const sealed = await seal(parsed.address, env.MAIL_DOMAIN, route, raw);
  if (!sealed.envelope) return rejected(sealed.reason, local);

  const token = await writeToken(env.GATEWAY_KEY, route.mailbox_id);
  let seq;
  if (env.RELAY_URL) {
    const res = await fetch(`${env.RELAY_URL}/v1/mailboxes/${route.mailbox_id}/messages`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/octet-stream" },
      body: sealed.envelope,
    });
    if (!res.ok) throw new Error(`relay refused the sealed message: HTTP ${res.status}`);
    seq = (await res.json()).seq;
  } else {
    const put = await mailboxStore(env, route.mailbox_id).put(token, sealed.envelope, now());
    if (put.error) throw new Error(`mailbox refused the sealed message: ${put.error}`);
    seq = put.seq;
  }
  log({ event: "deliver", alias: local, outcome: "delivered", seq });
  return { outcome: "delivered", seq };
}

async function readBody(request, limit) {
  const body = new Uint8Array(await request.arrayBuffer());
  return body.length > limit ? null : body;
}

async function handle(request, env) {
  const url = new URL(request.url);
  const parts = url.pathname.split("/").filter(Boolean);
  const method = request.method;

  if (method === "GET" && url.pathname === "/health") {
    return json(200, {
      ok: configured(env),
      service: "nido-inbox-gateway",
      mail_domain: env.MAIL_DOMAIN,
      relay: env.RELAY_URL ? "external" : "built-in",
    });
  }

  // Relay API: /v1/mailboxes/{id}[/messages|/ack]
  if (parts[0] === "v1" && parts[1] === "mailboxes" && parts.length >= 3) {
    const id = parts[2];
    if (!HEX64.test(id)) return fail("bad_request", "malformed mailbox id");
    const store = mailboxStore(env, id);
    if (method === "PUT" && parts.length === 3) {
      let req;
      try {
        req = await request.json();
      } catch {
        return fail("bad_request", "malformed request body");
      }
      if (!HEX64.test(req.read_token_hash ?? "") || !HEX64.test(req.write_token_hash ?? "")) {
        return fail("bad_request", "malformed token hash");
      }
      const r = await store.create(req.read_token_hash, req.write_token_hash);
      return r.error ? fail(r.error) : json(201, {});
    }
    const token = bearer(request);
    if (!token) return fail("unauthorized");
    if (method === "POST" && parts[3] === "messages") {
      const blob = await readBody(request, MAX_BLOB_BYTES);
      if (!blob) return fail("too_large");
      const r = await store.put(token, blob, now());
      return r.error ? fail(r.error) : json(201, { seq: r.seq });
    }
    if (method === "GET" && parts[3] === "messages") {
      const since = Number.parseInt(url.searchParams.get("since") ?? "0", 10) || 0;
      const r = await store.fetchSince(token, since, now());
      return r.error ? fail(r.error) : json(200, { messages: r.messages });
    }
    if (method === "POST" && parts[3] === "ack") {
      let req;
      try {
        req = await request.json();
      } catch {
        return fail("bad_request", "malformed request body");
      }
      const r = await store.ack(token, Number(req.up_to) || 0, now());
      return r.error ? fail(r.error) : json(200, { deleted: r.deleted });
    }
  }

  // Admin API.
  if (parts[0] === "v1" && (parts[1] === "aliases" || parts[1] === "deliver")) {
    if (!(await isAdmin(env, request))) return fail("unauthorized");
    if (method === "POST" && parts[1] === "aliases" && parts.length === 2) {
      let req;
      try {
        req = await request.json();
      } catch {
        return fail("bad_request", "malformed request body");
      }
      const parsed = await parseRecipient(`${req.local}@${env.MAIL_DOMAIN}`, env.MAIL_DOMAIN);
      if (!parsed.address) return fail("bad_request", "not a valid alias");
      if (!HEX64.test(req.mailbox_id ?? "") || !HEX64.test(req.public_key ?? "")) {
        return fail("bad_request", "malformed mailbox id or public key");
      }
      const local = parsed.address.split("@")[0];
      const r = await routesStore(env).insert(local, {
        mailbox_id: req.mailbox_id,
        public_key: req.public_key,
        status: "active",
      });
      if (r.error) return fail(r.error);
      const write = await writeToken(env.GATEWAY_KEY, req.mailbox_id);
      return json(201, { address: parsed.address, write_token_hash: await tokenHash(write) });
    }
    if (method === "DELETE" && parts[1] === "aliases" && parts.length === 3) {
      const r = await routesStore(env).revoke(parts[2]);
      return r.error ? fail(r.error) : json(200, { status: "revoked" });
    }
    if (method === "POST" && parts[1] === "deliver") {
      const raw = await readBody(request, MAX_MAIL_BYTES);
      if (!raw) return json(200, { outcome: "rejected", reason: TOO_LARGE });
      const to = url.searchParams.get("to");
      if (!to) return fail("bad_request", "missing ?to=");
      return json(200, await deliver(env, to, raw));
    }
  }

  return fail("not_found", "no such endpoint");
}

export default {
  async fetch(request, env) {
    return handle(request, env);
  },

  async email(message, env) {
    if (!configured(env)) throw new Error("gateway secrets ADMIN_TOKEN and GATEWAY_KEY are not set");
    if (message.rawSize > MAX_MAIL_BYTES) {
      log({ event: "deliver", alias: null, outcome: "rejected", reason: TOO_LARGE });
      message.setReject(TOO_LARGE);
      return;
    }
    const raw = new Uint8Array(await new Response(message.raw).arrayBuffer());
    const result = await deliver(env, message.to, raw);
    raw.fill(0);
    if (result.outcome === "rejected") message.setReject(result.reason);
  },
};

/**
 * One class, two roles by instance name: "routes" holds the routing table;
 * "mailbox:<id>" holds one mailbox's sealed messages.
 */
export class InboxStore extends DurableObject {
  // ---- routing table ----

  async lookup(local) {
    return (await this.ctx.storage.get(`route:${local}`)) ?? null;
  }

  async insert(local, route) {
    const key = `route:${local}`;
    if ((await this.ctx.storage.get(key)) !== undefined) return { error: "conflict" };
    await this.ctx.storage.put(key, route);
    return { ok: true };
  }

  async revoke(local) {
    const key = `route:${local}`;
    const route = await this.ctx.storage.get(key);
    if (!route) return { error: "not_found" };
    // Kept as a tombstone: a revoked alias is never reissued.
    await this.ctx.storage.put(key, { ...route, status: "revoked" });
    return { ok: true };
  }

  // ---- one mailbox ----

  async create(readHash, writeHash) {
    const meta = await this.ctx.storage.get("meta");
    if (meta) {
      return meta.read_hash === readHash && meta.write_hash === writeHash
        ? { ok: true }
        : { error: "conflict" };
    }
    await this.ctx.storage.put("meta", { read_hash: readHash, write_hash: writeHash, next_seq: 1 });
    return { ok: true };
  }

  async #authorised(role, token) {
    const meta = await this.ctx.storage.get("meta");
    if (!meta) return { error: "not_found" };
    const hash = role === "write" ? meta.write_hash : meta.read_hash;
    if (!(await tokenMatches(hash, token))) return { error: "unauthorized" };
    return { meta };
  }

  async #messages() {
    const list = await this.ctx.storage.list({ prefix: "m:" });
    return [...list.entries()].map(([key, m]) => ({ key, ...m }));
  }

  async #delete(keys) {
    // storage.delete takes at most 128 keys per call.
    for (let i = 0; i < keys.length; i += 128) {
      await this.ctx.storage.delete(keys.slice(i, i + 128));
    }
  }

  async #expire(at) {
    const stale = (await this.#messages()).filter((m) => at - m.received_at >= RETENTION_SECS);
    await this.#delete(stale.map((m) => m.key));
    return stale.length;
  }

  async put(token, blob, at) {
    if (blob.length > MAX_BLOB_BYTES) return { error: "too_large" };
    const auth = await this.#authorised("write", token);
    if (auth.error) return auth;
    await this.#expire(at);
    const seq = auth.meta.next_seq;
    await this.ctx.storage.put({
      meta: { ...auth.meta, next_seq: seq + 1 },
      [`m:${String(seq).padStart(16, "0")}`]: { seq, received_at: at, blob },
    });
    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm((at + RETENTION_SECS) * 1000);
    }
    return { seq };
  }

  async fetchSince(token, since, at) {
    const auth = await this.#authorised("read", token);
    if (auth.error) return auth;
    await this.#expire(at);
    const messages = (await this.#messages())
      .filter((m) => m.seq > since)
      .map((m) => ({ seq: m.seq, received_at: m.received_at, blob: base64(m.blob) }));
    return { messages };
  }

  async ack(token, upTo, at) {
    const auth = await this.#authorised("read", token);
    if (auth.error) return auth;
    await this.#expire(at);
    const done = (await this.#messages()).filter((m) => m.seq <= upTo);
    await this.#delete(done.map((m) => m.key));
    return { deleted: done.length };
  }

  async alarm() {
    await this.#expire(now());
    const left = await this.#messages();
    if (left.length) {
      const oldest = Math.min(...left.map((m) => m.received_at));
      await this.ctx.storage.setAlarm((oldest + RETENTION_SECS) * 1000);
    }
  }
}
