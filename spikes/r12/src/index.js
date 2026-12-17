// Answers https://<name>.<zone>/.well-known/atproto-did from the Nido name
// record, so every Nido name can be a Bluesky handle with no per-user DNS:
// one wildcard host and one route serve them all.
// Spec: https://atproto.com/specs/handle ("HTTPS well-known Method").

import records from "../names.json";

const PATH = "/.well-known/atproto-did";

// Labels that are services on the zone, never handles (the atproto spec
// recommends reserving common ones). Extend from a public reserved-names list.
const RESERVED = new Set([
  "www", "mail", "api", "admin", "app", "auth", "id", "login", "relay",
  "gateway", "docs", "status", "support", "_atproto",
]);

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const DID = /^did:(?:plc:[a-z2-7]{24}|web:[a-zA-Z0-9._%-]+)$/;

// The one place that knows where records come from. A chain-backed source
// replaces this without touching the handler.
export const jsonRecords = {
  async get(name) {
    return Object.hasOwn(records, name) && name !== "_comment" ? records[name] : null;
  },
};

export function nameFromHost(host, zone) {
  const h = host.toLowerCase().replace(/\.$/, "");
  const suffix = `.${zone}`;
  if (!h.endsWith(suffix)) return null;
  const label = h.slice(0, -suffix.length);
  if (!LABEL.test(label) || RESERVED.has(label)) return null; // also rejects a.b.<zone>
  return label;
}

export async function handle(request, env, source = jsonRecords) {
  const url = new URL(request.url);
  if (url.pathname !== PATH) return new Response("not found\n", { status: 404 });
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("method not allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
  }
  const name = nameFromHost(url.hostname, env.NAME_ZONE);
  const did = name ? (await source.get(name))?.atproto?.did : null;
  if (!did || !DID.test(did)) return new Response("no atproto DID for this host\n", { status: 404 });
  return new Response(did, {
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=300" },
  });
}

export default { fetch: (request, env) => handle(request, env) };
