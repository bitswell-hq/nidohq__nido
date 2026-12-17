// Write the provider's dev secrets as an env file for `wrangler dev
// --env-file`, plus the matching files the local gateway and Demo Notes read.
//
//   node scripts/dev-secrets.mjs <out-dir> [demo-notes-redirect-uri]
//
// Everything here is a labelled test value: the signing key's kid starts
// with "test-", and none of it may be used outside local runs.

import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { exportJWK, generateKeyPair } from "jose";

const out = process.argv[2];
if (!out) {
  console.error("usage: node scripts/dev-secrets.mjs <out-dir> [demo-notes-redirect-uri]");
  process.exit(2);
}
const redirectUri = process.argv[3] ?? "http://localhost:3000/callback";
mkdirSync(out, { recursive: true });

const { privateKey } = await generateKeyPair("ES256", { extractable: true });
const jwk = await exportJWK(privateKey);
jwk.kid = `test-${randomBytes(6).toString("hex")}`;

const hex = (n) => randomBytes(n).toString("hex");
const gatewayAdminToken = hex(32);
const gatewayKey = hex(32);
const demoNotesSecret = randomBytes(24).toString("base64url");
const sha = (s) => createHash("sha256").update(s).digest("hex");

const clients = [
  {
    client_id: "demo-notes",
    client_name: "Demo Notes",
    redirect_uris: [redirectUri],
    client_secret_sha256: sha(demoNotesSecret),
  },
];

const env = {
  SIGNING_KEY_JWK: JSON.stringify(jwk),
  PAIRWISE_SECRET: hex(32),
  GATEWAY_ADMIN_TOKEN: gatewayAdminToken,
  CLIENTS: JSON.stringify(clients),
};
// Single quotes: dotenv takes the value literally (the JSON has none).
const line = (k, v) => `${k}='${v}'`;
writeFileSync(join(out, "provider.secrets.env"), Object.entries(env).map(([k, v]) => line(k, v)).join("\n") + "\n", { mode: 0o600 });
writeFileSync(join(out, "gateway-admin-token"), gatewayAdminToken + "\n", { mode: 0o600 });
writeFileSync(join(out, "gateway-key"), gatewayKey + "\n", { mode: 0o600 });
writeFileSync(
  join(out, "demo-notes.json"),
  JSON.stringify({ client_id: "demo-notes", client_secret: demoNotesSecret, redirect_uri: redirectUri }, null, 2) + "\n",
  { mode: 0o600 },
);
console.log(`test secrets written to ${out} (signing key ${jwk.kid})`);
