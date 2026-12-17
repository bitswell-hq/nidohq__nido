// R5 checks, all local: nothing is served from nido.fyi.
//   1. The association file and entitlement pass the static rules; broken
//      variants fail them.
//   2. Served the way Cloudflare Pages serves nido.fyi (`wrangler pages dev`,
//      which applies `_headers`), the file comes back 200, as JSON, with no
//      redirect. Without the `_headers` rule it does not come back as JSON.
//   3. codesign embeds the entitlement in a binary (ad hoc signature).

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync, copyFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { covering, paths, readEntitlements, validate } from "./validate.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "nido-r5-"));
const children = [];
after(() => {
  for (const c of children) c.kill("SIGTERM");
  rmSync(scratch, { recursive: true, force: true });
});

function variant(name, edit) {
  const dir = join(scratch, name);
  cpSync(here, dir, { recursive: true, filter: (p) => !p.includes("node_modules") && !p.includes(".wrangler") });
  edit(dir);
  return {
    app: join(dir, "app.json"),
    aasa: join(dir, "site/.well-known/apple-app-site-association"),
    entitlements: join(dir, "Nido.entitlements"),
  };
}

test("association file and entitlement pass in development", () => {
  assert.deepEqual(validate().errors, []);
});

test("release refuses the placeholder team ID and nothing else", () => {
  assert.deepEqual(validate({ release: true }).errors, ["team ID is the placeholder"]);
});

test("every account subdomain, and the apex, is covered by a webcredentials entry", () => {
  const entries = readEntitlements(paths.entitlements)["com.apple.developer.associated-domains"];
  assert.equal(covering("nido.fyi", entries), "nido.fyi");
  assert.equal(covering("cdqwzdepzpejphd3brckajqp3bbccgapnoojasjezdx553efx3l7mdjc.nido.fyi", entries), "*.nido.fyi");
  assert.equal(covering("willem.test.nido.fyi", entries), "*.test.nido.fyi");
  assert.equal(covering("nido.fyi.evil.com", entries), null);
});

for (const [why, edit, expected] of [
  ["the app is missing from webcredentials.apps", (d) => {
    const f = join(d, "site/.well-known/apple-app-site-association");
    writeFileSync(f, JSON.stringify({ webcredentials: { apps: ["YYYYYYYYYY.other.app"] } }));
  }, /does not list the app/],
  ["the file is not JSON", (d) => writeFileSync(join(d, "site/.well-known/apple-app-site-association"), "webcredentials"), /not JSON/],
  ["an entry has a scheme and path", (d) => {
    const f = join(d, "Nido.entitlements");
    writeFileSync(f, readFileSync(f, "utf8").replace("webcredentials:nido.fyi<", "webcredentials:https://nido.fyi/<"));
  }, /no scheme, path or trailing slash/],
  ["the wildcard entry is missing", (d) => {
    const f = join(d, "Nido.entitlements");
    writeFileSync(f, readFileSync(f, "utf8").replace("\t\t<string>webcredentials:*.nido.fyi</string>\n", ""));
  }, /no webcredentials entry for \*\.nido\.fyi/],
  ["the plist is malformed", (d) => {
    const f = join(d, "Nido.entitlements");
    writeFileSync(f, readFileSync(f, "utf8").replace("</array>", ""));
  }, /does not lint/],
]) {
  test(`fails when ${why}`, () => {
    const { errors } = validate({ files: variant(why.replace(/\W+/g, "-"), edit) });
    assert.ok(errors.some((e) => expected.test(e)), errors.join("; "));
  });
}

test("a release build refuses ?mode=developer", () => {
  const files = variant("mode", (d) => {
    const f = join(d, "Nido.entitlements");
    writeFileSync(f, readFileSync(f, "utf8").replace("webcredentials:nido.fyi<", "webcredentials:nido.fyi?mode=developer<"));
  });
  assert.deepEqual(validate({ files }).errors, []);
  assert.ok(validate({ files, release: true }).errors.some((e) => /alternate mode/.test(e)));
});

async function pagesDev(siteDir, port) {
  const child = spawn(join(here, "node_modules/.bin/wrangler"), ["pages", "dev", siteDir, "--port", String(port), "--ip", "127.0.0.1"], {
    cwd: dirname(siteDir),
    env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let log = "";
  child.stdout.on("data", (d) => (log += d));
  child.stderr.on("data", (d) => (log += d));
  const deadline = Date.now() + 60_000;
  for (;;) {
    try {
      await fetch(`http://127.0.0.1:${port}/`);
      return child;
    } catch {
      if (Date.now() > deadline || child.exitCode !== null) throw new Error(`pages dev did not start:\n${log}`);
      await new Promise((r) => setTimeout(r, 300));
    }
  }
}

const URL_PATH = "/.well-known/apple-app-site-association";

test("served as Pages serves it: 200, application/json, no redirect, same bytes", async () => {
  const site = join(scratch, "served", "site");
  cpSync(join(here, "site"), site, { recursive: true });
  await pagesDev(site, 8791);
  const res = await fetch(`http://127.0.0.1:8791${URL_PATH}`, { redirect: "manual" });
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /^application\/json/);
  assert.equal(await res.text(), readFileSync(paths.aasa, "utf8"));
});

test("without the _headers rule, Pages does not send it as JSON", async () => {
  const site = join(scratch, "no-headers", "site");
  cpSync(join(here, "site"), site, { recursive: true });
  rmSync(join(site, "_headers"));
  await pagesDev(site, 8792);
  const res = await fetch(`http://127.0.0.1:8792${URL_PATH}`, { redirect: "manual" });
  assert.equal(res.status, 200);
  assert.doesNotMatch(res.headers.get("content-type") ?? "", /^application\/json/);
});

test("codesign embeds the entitlement (ad hoc signature)", () => {
  const bin = join(scratch, "true");
  copyFileSync("/usr/bin/true", bin);
  execFileSync("codesign", ["-f", "-s", "-", "--entitlements", paths.entitlements, bin], { stdio: "pipe" });
  const shown = execFileSync("codesign", ["-d", "--entitlements", "-", "--xml", bin], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  assert.match(shown, /webcredentials:\*\.nido\.fyi/);
});
