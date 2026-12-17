import { describe, expect, it } from "vitest";
import { exportJWK, generateKeyPair, importJWK, jwtVerify } from "jose";

import { ConfigError, loadConfig, sectorOf, type Config, type Env } from "../src/config";
import { isValidLocal, parsePool } from "../src/gateway";
import { discovery, jwks, pairwiseSub, pkceMatches, signIdToken } from "../src/oidc";

async function testEnv(overrides: Partial<Env> = {}): Promise<Env> {
  const { privateKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = { ...(await exportJWK(privateKey)), kid: "test-unit" };
  return {
    PROVIDER_STATE: undefined as unknown as Env["PROVIDER_STATE"],
    ISSUER: "http://localhost:8787/",
    RP_ID: "localhost",
    MAIL_DOMAIN: "mail.nido.fyi",
    GATEWAY_URL: "http://127.0.0.1:8790",
    RELAY_URL: "http://127.0.0.1:8790",
    TEST_STAND_INS: "1",
    SIGNING_KEY_JWK: JSON.stringify(jwk),
    PAIRWISE_SECRET: "a".repeat(64),
    GATEWAY_ADMIN_TOKEN: "b".repeat(64),
    CLIENTS: JSON.stringify([
      { client_id: "demo-notes", client_name: "Demo Notes", redirect_uris: ["http://localhost:3000/callback"], client_secret_sha256: "00" },
    ]),
    ...overrides,
  };
}

describe("config", () => {
  it("refuses to run without the labelled stand-ins", async () => {
    expect(() => loadConfig({ ...({} as Env), TEST_STAND_INS: "0" })).toThrow(ConfigError);
  });

  it("refuses a test signing key whose kid is not labelled", async () => {
    const env = await testEnv();
    const jwk = { ...JSON.parse(env.SIGNING_KEY_JWK), kid: "prod-1" };
    expect(() => loadConfig({ ...env, SIGNING_KEY_JWK: JSON.stringify(jwk) })).toThrow(/test-/);
  });

  it("trims the issuer and derives the sector from the redirect host", async () => {
    const config = loadConfig(await testEnv());
    expect(config.issuer).toBe("http://localhost:8787");
    expect(sectorOf(config.clients[0])).toBe("localhost:3000");
  });
});

describe("metadata", () => {
  it("advertises the code flow, S256 and pairwise subjects at standard paths", async () => {
    const d = discovery(loadConfig(await testEnv()));
    expect(d.issuer).toBe("http://localhost:8787");
    expect(d.jwks_uri).toBe("http://localhost:8787/.well-known/jwks.json");
    expect(d.response_types_supported).toEqual(["code"]);
    expect(d.code_challenge_methods_supported).toEqual(["S256"]);
    expect(d.subject_types_supported).toEqual(["pairwise"]);
    expect(d.id_token_signing_alg_values_supported).toEqual(["ES256"]);
  });

  it("publishes the public key only", async () => {
    const { keys } = jwks(loadConfig(await testEnv()));
    expect(keys).toHaveLength(1);
    expect(keys[0]).not.toHaveProperty("d");
    expect(keys[0]).toMatchObject({ kty: "EC", crv: "P-256", alg: "ES256", use: "sig", kid: "test-unit" });
  });
});

describe("PKCE", () => {
  it("matches the RFC 7636 appendix B example", async () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    expect(await pkceMatches(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")).toBe(true);
    expect(await pkceMatches(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN")).toBe(false);
  });

  it("refuses verifiers outside the RFC's length and alphabet", async () => {
    expect(await pkceMatches("short", "x")).toBe(false);
    expect(await pkceMatches("a".repeat(129), "x")).toBe(false);
    expect(await pkceMatches("a".repeat(42) + "!", "x")).toBe(false);
  });
});

describe("pairwise subjects", () => {
  it("are stable per sector and unrelated across sectors and accounts", async () => {
    const config = loadConfig(await testEnv());
    const a = await pairwiseSub(config, "notes.example", "acct-1");
    expect(await pairwiseSub(config, "notes.example", "acct-1")).toBe(a);
    expect(await pairwiseSub(config, "tasks.example", "acct-1")).not.toBe(a);
    expect(await pairwiseSub(config, "notes.example", "acct-2")).not.toBe(a);
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("change with the pairwise secret", async () => {
    const one = loadConfig(await testEnv());
    const two = loadConfig(await testEnv({ PAIRWISE_SECRET: "c".repeat(64) }));
    expect(await pairwiseSub(one, "s", "a")).not.toBe(await pairwiseSub(two, "s", "a"));
  });
});

describe("ID tokens", () => {
  it("verify against the published key with the expected claims", async () => {
    const config: Config = loadConfig(await testEnv());
    const token = await signIdToken(config, {
      sub: "pairwise-sub",
      clientId: "demo-notes",
      email: "quiet-otter-42@mail.nido.fyi",
      hiddenEmail: true,
      authTime: 1_800_000_000,
      nonce: "n-0S6_WzA2Mj",
      now: Math.floor(Date.now() / 1000),
    });
    const key = await importJWK(jwks(config).keys[0], "ES256");
    const { payload, protectedHeader } = await jwtVerify(token, key, {
      issuer: "http://localhost:8787",
      audience: "demo-notes",
      algorithms: ["ES256"],
    });
    expect(protectedHeader).toMatchObject({ alg: "ES256", kid: "test-unit", typ: "JWT" });
    expect(payload).toMatchObject({
      sub: "pairwise-sub",
      email: "quiet-otter-42@mail.nido.fyi",
      email_verified: true,
      nido_hidden_email: true,
      nonce: "n-0S6_WzA2Mj",
      auth_time: 1_800_000_000,
    });
    expect(payload.exp! - payload.iat!).toBe(600);
  });
});

describe("alias pool", () => {
  const entry = (local: string) => ({
    local,
    mailbox_id: "11".repeat(32),
    public_key: "22".repeat(32),
    read_token_hash: "33".repeat(32),
  });
  const pool = (entries: unknown[], extra = {}) => ({ version: 1, mail_domain: "mail.nido.fyi", entries, ...extra });

  it("accepts the device's pool and keeps only the public fields", () => {
    const parsed = parsePool(pool([{ ...entry("quiet-otter-42"), secret: "x" }, entry("brave-lynx-17")]), "mail.nido.fyi");
    expect(parsed).toHaveLength(2);
    expect(parsed[0]).not.toHaveProperty("secret");
  });

  it("refuses the wrong domain, version, shapes and sizes", () => {
    const two = [entry("a-b-10"), entry("c-d-11")];
    expect(() => parsePool(pool(two, { mail_domain: "evil.example" }), "mail.nido.fyi")).toThrow(/domain/);
    expect(() => parsePool(pool(two, { version: 2 }), "mail.nido.fyi")).toThrow(/version/);
    expect(() => parsePool(pool([entry("a-b-10")]), "mail.nido.fyi")).toThrow(/entries/);
    expect(() => parsePool(pool([entry("a-b-10"), { ...entry("c"), public_key: "zz" }]), "mail.nido.fyi")).toThrow(/hex/);
    expect(() => parsePool(pool([entry("a-b-10"), entry("Bad+Alias")]), "mail.nido.fyi")).toThrow(/alias/);
  });

  it("uses the gateway's rule for local parts", () => {
    expect(isValidLocal("quiet-otter-42")).toBe(true);
    for (const bad of ["", "-x", "x-", "a+b", "A", "x".repeat(65)]) expect(isValidLocal(bad)).toBe(false);
  });
});
