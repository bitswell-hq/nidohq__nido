// The OpenID Connect pieces: provider metadata, the public key set, pairwise
// subjects, PKCE and ID tokens. Signing is jose's; nothing here signs or
// verifies by hand.

import { SignJWT, importJWK, type JWK } from "jose";
import type { Config } from "./config";
import { b64url, hmacSha256, sha256, timingSafeEqual } from "./crypto";

export const SCOPES = ["openid", "email", "offline_access"] as const;
export const ID_TOKEN_TTL_SECS = 600;
export const ACCESS_TOKEN_TTL_SECS = 600;
export const REFRESH_TOKEN_TTL_SECS = 30 * 24 * 3600;
export const CODE_TTL_SECS = 120;

/** OpenID Connect Discovery 1.0 metadata. */
export function discovery(config: Config) {
  const iss = config.issuer;
  return {
    issuer: iss,
    authorization_endpoint: `${iss}/authorize`,
    token_endpoint: `${iss}/token`,
    userinfo_endpoint: `${iss}/userinfo`,
    jwks_uri: `${iss}/.well-known/jwks.json`,
    scopes_supported: [...SCOPES],
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    subject_types_supported: ["pairwise"],
    id_token_signing_alg_values_supported: ["ES256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
    code_challenge_methods_supported: ["S256"],
    claims_supported: [
      "iss",
      "sub",
      "aud",
      "exp",
      "iat",
      "auth_time",
      "nonce",
      "email",
      "email_verified",
      "nido_hidden_email",
    ],
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    claims_parameter_supported: false,
  };
}

/** The public half of the signing key, as a JWK Set. */
export function jwks(config: Config): { keys: JWK[] } {
  const { kty, crv, x, y, kid } = config.signingJwk;
  return { keys: [{ kty, crv, x, y, kid, alg: "ES256", use: "sig" } as JWK] };
}

/**
 * The pairwise subject for one account at one sector (OpenID Connect Core
 * 8.1): HMAC-SHA256 under the provider's pairwise secret, so two apps on
 * different hosts get unrelated identifiers for the same user and cannot
 * match them up.
 */
export async function pairwiseSub(config: Config, sector: string, accountId: string) {
  return b64url(await hmacSha256(config.pairwiseSecret, ["nido-signin/v1/pairwise-sub", sector, accountId]));
}

/** RFC 7636 S256: BASE64URL(SHA256(verifier)) == challenge. */
export async function pkceMatches(verifier: string, challenge: string): Promise<boolean> {
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) return false;
  return timingSafeEqual(b64url(await sha256(verifier)), challenge);
}

export function isValidChallenge(challenge: string | null): challenge is string {
  return !!challenge && /^[A-Za-z0-9\-_]{43}$/.test(challenge);
}

export interface IdTokenInput {
  sub: string;
  clientId: string;
  email: string;
  hiddenEmail: boolean;
  authTime: number;
  nonce?: string;
  now: number;
}

export async function signIdToken(config: Config, t: IdTokenInput): Promise<string> {
  const { kid, ...jwk } = config.signingJwk;
  const key = await importJWK(jwk as JWK, "ES256");
  const claims: Record<string, unknown> = {
    email: t.email,
    email_verified: true,
    nido_hidden_email: t.hiddenEmail,
    auth_time: t.authTime,
  };
  if (t.nonce) claims.nonce = t.nonce;
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "ES256", kid, typ: "JWT" })
    .setIssuer(config.issuer)
    .setSubject(t.sub)
    .setAudience(t.clientId)
    .setIssuedAt(t.now)
    .setExpirationTime(t.now + ID_TOKEN_TTL_SECS)
    .sign(key);
}
