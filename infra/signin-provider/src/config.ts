// Worker configuration: bindings, secrets and the registered apps.

import type { ProviderState } from "./store";

export interface Env {
  PROVIDER_STATE: DurableObjectNamespace<ProviderState>;
  /** The issuer URL, e.g. https://nido.fyi (http://localhost:8787 in dev). */
  ISSUER: string;
  /** The WebAuthn relying party id passkeys are bound to. */
  RP_ID: string;
  /** The shared mail domain aliases and name addresses live on. */
  MAIL_DOMAIN: string;
  /** The alias gateway's admin API (alias create and revoke). */
  GATEWAY_URL: string;
  /** The relay that holds each alias's sealed mail. */
  RELAY_URL: string;
  /** "1" turns on the labelled stand-ins: test signing key, mock grants. */
  TEST_STAND_INS?: string;
  /** Secret: the ES256 private key as a JWK, with its `kid`. */
  SIGNING_KEY_JWK: string;
  /** Secret: the key pairwise subject identifiers are derived under. */
  PAIRWISE_SECRET: string;
  /** Secret: the gateway's admin credential. */
  GATEWAY_ADMIN_TOKEN: string;
  /** Secret: JSON array of registered apps, see {@link Client}. */
  CLIENTS: string;
}

/** A registered relying party (an app that signs users in with Nido). */
export interface Client {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  /** Hex SHA-256 of the client secret; the secret itself is never stored. */
  client_secret_sha256: string;
  /**
   * The sector pairwise subjects are computed for (OpenID Connect Core 8.1).
   * Defaults to the host of the first redirect URI, so apps on one host share
   * a subject and apps on different hosts never do.
   */
  sector_identifier?: string;
}

export interface Config {
  issuer: string;
  origin: string;
  rpId: string;
  mailDomain: string;
  gatewayUrl: string;
  relayUrl: string;
  testStandIns: boolean;
  signingJwk: JsonWebKey & { kid: string };
  pairwiseSecret: string;
  gatewayAdminToken: string;
  clients: Client[];
}

export class ConfigError extends Error {}

export function loadConfig(env: Env): Config {
  const need = (name: keyof Env): string => {
    const v = env[name];
    if (typeof v !== "string" || v.length === 0) throw new ConfigError(`${name} is not set`);
    return v;
  };
  const testStandIns = env.TEST_STAND_INS === "1";
  // Grants are checked by a mock until the Perch grant checker exists, so the
  // provider only runs with the stand-ins switched on, and says so.
  if (!testStandIns) {
    throw new ConfigError(
      "no production grant checker yet: run with TEST_STAND_INS=1 (mock grants, test signing key)",
    );
  }
  const issuer = need("ISSUER").replace(/\/+$/, "");
  const signingJwk = JSON.parse(need("SIGNING_KEY_JWK")) as JsonWebKey & { kid: string };
  if (signingJwk.kty !== "EC" || signingJwk.crv !== "P-256" || !signingJwk.d) {
    throw new ConfigError("SIGNING_KEY_JWK must be a private P-256 JWK");
  }
  if (!signingJwk.kid || (testStandIns && !signingJwk.kid.startsWith("test-"))) {
    throw new ConfigError("the test signing key's kid must start with 'test-'");
  }
  const pairwiseSecret = need("PAIRWISE_SECRET");
  if (pairwiseSecret.length < 32) throw new ConfigError("PAIRWISE_SECRET is too short");
  const clients = JSON.parse(need("CLIENTS")) as Client[];
  return {
    issuer,
    origin: new URL(issuer).origin,
    rpId: need("RP_ID"),
    mailDomain: need("MAIL_DOMAIN").toLowerCase(),
    gatewayUrl: need("GATEWAY_URL").replace(/\/+$/, ""),
    relayUrl: need("RELAY_URL").replace(/\/+$/, ""),
    testStandIns,
    signingJwk,
    pairwiseSecret,
    gatewayAdminToken: need("GATEWAY_ADMIN_TOKEN"),
    clients,
  };
}

export function findClient(config: Config, clientId: string | null): Client | undefined {
  return clientId ? config.clients.find((c) => c.client_id === clientId) : undefined;
}

export function sectorOf(client: Client): string {
  return client.sector_identifier ?? new URL(client.redirect_uris[0]).host;
}
