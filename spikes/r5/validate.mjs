// Static checks on the association file and the app entitlement, against the
// rules in Apple's "Supporting associated domains" and the
// com.apple.developer.associated-domains entitlement reference.
//
//   node validate.mjs            # development: placeholder team ID allowed
//   node validate.mjs --release  # refuses the placeholder and ?mode= entries
//
// Exits non-zero with every failed check listed.

import { execFileSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const paths = {
  app: join(here, "app.json"),
  aasa: join(here, "site/.well-known/apple-app-site-association"),
  entitlements: join(here, "Nido.entitlements"),
};

const SERVICES = new Set(["webcredentials", "applinks", "activitycontinuation", "appclips"]);
const APP_ID = /^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;
const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const ENTRY = new RegExp(`^([a-z]+):((?:\\*\\.)?${LABEL}(?:\\.${LABEL})+)(?:\\?mode=(developer|managed|developer\\+managed))?$`);
const PLACEHOLDER_TEAM = "XXXXXXXXXX";

export function readEntitlements(file) {
  execFileSync("plutil", ["-lint", file], { stdio: "pipe" });
  return JSON.parse(execFileSync("plutil", ["-convert", "json", "-o", "-", file], { encoding: "utf8" }));
}

// Which entitlement entry covers an RP ID. Apple matches the longest entry;
// `*.d` matches every subdomain of d but not d itself.
export function covering(rpId, entries) {
  const hits = entries
    .map((e) => e.match(ENTRY))
    .filter((m) => m && m[1] === "webcredentials")
    .map((m) => m[2])
    .filter((d) => (d.startsWith("*.") ? rpId.endsWith(d.slice(1)) && rpId !== d.slice(2) : rpId === d));
  return hits.sort((a, b) => b.length - a.length)[0] ?? null;
}

export function validate({ release = false, files = paths } = {}) {
  const errors = [];
  const fail = (m) => errors.push(m);
  const app = JSON.parse(readFileSync(files.app, "utf8"));
  const appId = `${app.teamId}.${app.bundleId}`;

  // The association file.
  const raw = readFileSync(files.aasa);
  if (statSync(files.aasa).size > 128 * 1024) fail("association file is over 128 KB");
  let aasa;
  try {
    aasa = JSON.parse(raw.toString("utf8"));
  } catch (e) {
    fail(`association file is not JSON: ${e.message}`);
    return { errors, appId };
  }
  if (typeof aasa !== "object" || Array.isArray(aasa) || aasa === null) fail("association file is not a JSON object");
  for (const k of Object.keys(aasa)) if (!SERVICES.has(k)) fail(`unknown top-level key ${k}`);
  const apps = aasa.webcredentials?.apps;
  if (!Array.isArray(apps) || apps.length === 0) fail("webcredentials.apps is missing or empty");
  else {
    for (const a of apps) if (typeof a !== "string" || !APP_ID.test(a)) fail(`webcredentials.apps entry ${JSON.stringify(a)} is not <team ID>.<bundle ID>`);
    if (!apps.includes(appId)) fail(`webcredentials.apps does not list the app ${appId}`);
  }

  // The entitlement.
  let ent;
  try {
    ent = readEntitlements(files.entitlements);
  } catch (e) {
    fail(`entitlements file does not lint: ${String(e.stderr ?? e.message).trim()}`);
    return { errors, appId };
  }
  const entries = ent["com.apple.developer.associated-domains"];
  if (!Array.isArray(entries) || entries.length === 0) fail("com.apple.developer.associated-domains is missing or empty");
  for (const e of entries ?? []) {
    const m = typeof e === "string" && e.match(ENTRY);
    if (!m) { fail(`entitlement entry ${JSON.stringify(e)} is not <service>:<domain>[?mode=…] (no scheme, path or trailing slash)`); continue; }
    if (!SERVICES.has(m[1])) fail(`entitlement entry ${e} names an unknown service`);
    if (m[1] === "appclips" && m[2].startsWith("*.")) fail(`appclips cannot use a wildcard: ${e}`);
    if (release && m[3]) fail(`release build keeps an alternate mode: ${e}`);
  }
  for (const d of app.domains) {
    if (!(entries ?? []).some((e) => e.replace(/\?mode=.*$/, "") === `webcredentials:${d}`)) fail(`no webcredentials entry for ${d}`);
  }
  if (release && app.teamId === PLACEHOLDER_TEAM) fail("team ID is the placeholder");
  return { errors, appId, entries, aasa };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const release = process.argv.includes("--release");
  const { errors, appId, entries } = validate({ release });
  for (const rp of ["nido.fyi", "willem.nido.fyi", "test.nido.fyi", "willem.test.nido.fyi", "a.b.nido.fyi"]) {
    console.log(`RP ID ${rp.padEnd(22)} covered by ${entries ? covering(rp, entries) ?? "nothing" : "?"}`);
  }
  if (errors.length) {
    console.error(`FAIL (${release ? "release" : "development"}), app ${appId}:\n- ${errors.join("\n- ")}`);
    process.exit(1);
  }
  console.log(`ok (${release ? "release" : "development"}), app ${appId}`);
}
