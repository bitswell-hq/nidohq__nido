// R2: per-alias forwarding to an existing inbox, layered on the gateway
// Worker without changing it. An alias with a forwarding entry goes to the
// user's Gmail or iCloud address through Email Routing's forward(); every
// other alias is sealed by the gateway exactly as before.
//
// The forwarding table is separate from the gateway's routing table on
// purpose: the routing table maps an alias to a mailbox id and public key and
// nothing else, while this table holds the one thing the sealed path never
// stores, the user's real address.

import { DurableObject } from "cloudflare:workers";
import gateway, { InboxStore } from "../../infra/inbox-gateway/src/worker.js";
import { parseRecipient, tokenHash, tokenMatches } from "../../infra/inbox-gateway/src/core.js";

export { InboxStore };

const NO_SUCH_ADDRESS = "5.1.1 Address does not exist";
// One address, no display name; the forward target is checked again by
// Cloudflare, which accepts only verified destination addresses.
const ADDRESS = /^[^\s@<>()",;:]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

const json = (status, body) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const forwards = (env) => env.FORWARDS.get(env.FORWARDS.idFromName("forwards"));
const routes = (env) => env.INBOX.get(env.INBOX.idFromName("routes"));

async function isAdmin(env, request) {
  const h = request.headers.get("authorization") ?? "";
  if (!h.startsWith("Bearer ") || !/^[0-9a-f]{64}$/.test(env.ADMIN_TOKEN ?? "")) return false;
  return tokenMatches(await tokenHash(env.ADMIN_TOKEN), h.slice(7).trim());
}

const log = (event) => console.log(JSON.stringify(event)); // alias and outcome only

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const m = url.pathname.match(/^\/v1\/aliases\/([a-z0-9-]{1,64})\/forward$/);
    if (!m) return gateway.fetch(request, env, ctx);
    if (!(await isAdmin(env, request))) return json(401, { error: "unauthorized" });
    const local = m[1];
    const route = await routes(env).lookup(local);
    if (!route || route.status !== "active") return json(404, { error: "no such alias" });
    if (request.method === "PUT") {
      let to;
      try {
        to = (await request.json()).to;
      } catch {
        return json(400, { error: "malformed request body" });
      }
      if (typeof to !== "string" || !ADDRESS.test(to)) return json(400, { error: "not a single email address" });
      await forwards(env).set(local, to.toLowerCase());
      return json(200, { mode: "forward" });
    }
    if (request.method === "DELETE") {
      await forwards(env).remove(local);
      return json(200, { mode: "seal" });
    }
    return json(405, { error: "PUT or DELETE" });
  },

  async email(message, env, ctx) {
    const parsed = await parseRecipient(message.to, env.MAIL_DOMAIN);
    if (parsed.address) {
      const local = parsed.address.split("@")[0];
      const to = await forwards(env).get(local);
      if (to) {
        // Revocation wins over forwarding: same answer as an unknown alias.
        const route = await routes(env).lookup(local);
        if (!route || route.status !== "active") {
          log({ event: "deliver", alias: local, outcome: "rejected" });
          message.setReject(NO_SUCH_ADDRESS);
          return;
        }
        await message.forward(to, new Headers({ "X-Nido-Alias": parsed.address }));
        log({ event: "deliver", alias: local, outcome: "forwarded" });
        return;
      }
    }
    return gateway.email(message, env, ctx);
  },
};

/** alias local part -> forwarding address. */
export class ForwardTable extends DurableObject {
  async get(local) {
    return (await this.ctx.storage.get(`fwd:${local}`)) ?? null;
  }
  async set(local, to) {
    await this.ctx.storage.put(`fwd:${local}`, to);
  }
  async remove(local) {
    await this.ctx.storage.delete(`fwd:${local}`);
  }
}
