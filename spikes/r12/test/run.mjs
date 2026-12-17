// End-to-end check of the handle Worker under `wrangler dev`, resolved by the
// stock @atproto/identity resolvers that Bluesky's services use.
//
// Stand-ins: DNS is off (no per-user TXT records exist, which is the point),
// HTTPS to <name>.nido.fyi is routed to the local Worker with the right Host
// header, and the PLC directory is a local server holding mock DID documents.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Secp256k1Keypair } from "@atproto/crypto";
import { DidResolver, HandleResolver } from "@atproto/identity";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const PORT = Number(process.env.R12_PORT ?? 8790);
const WORKER = `http://127.0.0.1:${PORT}`;

// --- mock PLC directory -------------------------------------------------
const key = await Secp256k1Keypair.create();
const multibase = key.did().slice("did:key:".length);
const doc = (did, handle) => ({
  "@context": ["https://www.w3.org/ns/did/v1"],
  id: did,
  alsoKnownAs: [`at://${handle}`],
  verificationMethod: [{ id: `${did}#atproto`, type: "Multikey", controller: did, publicKeyMultibase: multibase }],
  service: [{ id: "#atproto_pds", type: "AtprotoPersonalDataServer", serviceEndpoint: "https://pds.invalid" }],
});
const plcDocs = {
  // Linked back: this DID's document claims the Nido handle.
  "did:plc:q3n7v5wkx4c2m6rfyh4ztgpa": doc("did:plc:q3n7v5wkx4c2m6rfyh4ztgpa", "willem.nido.fyi"),
  // Not linked back: the record points here, the DID claims another handle.
  "did:plc:b7pm2xk5yq4dgwz3n6lvr4ts": doc("did:plc:b7pm2xk5yq4dgwz3n6lvr4ts", "bob.bsky.social"),
};
const plc = http.createServer((req, res) => {
  const d = plcDocs[decodeURIComponent(req.url.slice(1))];
  res.writeHead(d ? 200 : 404, { "content-type": "application/json" });
  res.end(d ? JSON.stringify(d) : "{}");
});
await new Promise((r) => plc.listen(0, "127.0.0.1", r));
const plcUrl = `http://127.0.0.1:${plc.address().port}`;

// --- HTTPS to the handle host, delivered to the local Worker -------------
// Node's fetch will not send a custom Host header, so use node:http.
function hostFetch(url, init = {}) {
  const u = new URL(url);
  return new Promise((resolve, reject) => {
    const req = http.request(
      `${WORKER}${u.pathname}${u.search}`,
      { method: init.method ?? "GET", headers: { host: u.host }, signal: init.signal },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve(new Response(res.statusCode === 204 ? null : Buffer.concat(chunks), {
            status: res.statusCode,
            headers: res.headers,
          })),
        );
      },
    );
    req.on("error", reject);
    req.end();
  });
}

class NoDnsHandleResolver extends HandleResolver {
  async resolveDns() { return undefined; }
  async resolveDnsBackup() { return undefined; }
}
const handles = new NoDnsHandleResolver({ fetch: hostFetch, timeout: 5000 });
const dids = new DidResolver({ plcUrl, fetch: globalThis.fetch, timeout: 5000 });

// The check a Bluesky AppView or PDS makes before showing a handle.
async function verify(handle) {
  const did = await handles.resolve(handle);
  if (!did) return { did: undefined, verified: false };
  const data = await dids.resolveAtprotoData(did);
  return { did, verified: data.handle === handle.toLowerCase() };
}

// --- wrangler dev -------------------------------------------------------
const wrangler = spawn(join(root, "node_modules/.bin/wrangler"), ["dev", "--port", String(PORT), "--ip", "127.0.0.1"], {
  cwd: root,
  env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "1" },
  stdio: ["ignore", "pipe", "pipe"],
});
let log = "";
wrangler.stdout.on("data", (d) => (log += d));
wrangler.stderr.on("data", (d) => (log += d));
const deadline = Date.now() + 60_000;
for (;;) {
  try {
    await fetch(`${WORKER}/`);
    break;
  } catch {
    if (Date.now() > deadline || wrangler.exitCode !== null) {
      console.error(log);
      throw new Error("wrangler dev did not start");
    }
    await new Promise((r) => setTimeout(r, 300));
  }
}

test.after(() => {
  wrangler.kill("SIGTERM");
  plc.close();
});

test("a Nido name resolves to its DID and the DID links back: verified handle", async () => {
  assert.deepEqual(await verify("willem.nido.fyi"), { did: "did:plc:q3n7v5wkx4c2m6rfyh4ztgpa", verified: true });
});

test("handles are case-insensitive", async () => {
  assert.equal(await handles.resolve("WiLLem.Nido.FYI"), "did:plc:q3n7v5wkx4c2m6rfyh4ztgpa");
});

test("a record pointing at a DID that does not claim the handle does not verify", async () => {
  assert.deepEqual(await verify("bob.nido.fyi"), { did: "did:plc:b7pm2xk5yq4dgwz3n6lvr4ts", verified: false });
});

test("did:web DIDs are served as well", async () => {
  assert.equal(await handles.resolve("carol.nido.fyi"), "did:web:carol.example.net");
});

for (const [why, handle] of [
  ["no such name", "nobody.nido.fyi"],
  ["name without a Bluesky link", "alice.nido.fyi"],
  ["malformed DID in the record", "dora.nido.fyi"],
  ["reserved label", "mail.nido.fyi"],
  ["nested label", "a.willem.nido.fyi"],
  ["zone apex", "nido.fyi"],
  ["another zone", "willem.example.org"],
]) {
  test(`no DID: ${why} (${handle})`, async () => {
    assert.equal(await handles.resolve(handle), undefined);
  });
}

test("wire format: 200, text/plain, bare DID, cacheable", async () => {
  const res = await hostFetch("https://willem.nido.fyi/.well-known/atproto-did");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /^text\/plain/);
  assert.equal(await res.text(), "did:plc:q3n7v5wkx4c2m6rfyh4ztgpa");
  assert.match(res.headers.get("cache-control"), /max-age=/);
});

test("other paths and methods are refused", async () => {
  assert.equal((await hostFetch("https://willem.nido.fyi/")).status, 404);
  assert.equal((await hostFetch("https://willem.nido.fyi/.well-known/atproto-did", { method: "POST" })).status, 405);
});
