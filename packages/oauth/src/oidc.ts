// Relative, not a package import: the build inlines @tbdhdev/auth-jwt, so @tbdhdev/auth-oauth stays zero-dependency.
import { type Alg, JwtError, verify } from "../../jwt/src/index.ts";
import { OAuth2Error } from "./errors.ts";

/** Claims of a verified OpenID Connect id_token. */
export interface IdTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  nonce?: string;
  azp?: string;
  auth_time?: number;
  [claim: string]: unknown;
}

export type Jwk = JsonWebKey & { kid?: string };

export interface IdTokenChecks {
  /** Whether `iss` is an accepted issuer. */
  isIssuer: (iss: string, claims: Record<string, unknown>) => boolean;
  clientId: string;
  /** The nonce sent in the authorization request, if any. */
  nonce?: string;
  /** Returns the issuer's signing keys; `refresh` asks for a fresh copy. */
  getKeys: (refresh: boolean) => Promise<Jwk[]>;
}

const CLOCK_SKEW_SECONDS = 60;

// Asymmetric JWS algorithms only: "none" and HMAC are rejected.
const ALGORITHMS: Alg[] = ["EdDSA", "Ed25519"];

for (const bits of [256, 384, 512] as const) ALGORITHMS.push(`RS${bits}`, `PS${bits}`, `ES${bits}`);

/** Verifies an id_token's signature and claims per OpenID Connect Core §3.1.3.7. */
export async function checkIdToken(token: string, checks: IdTokenChecks): Promise<IdTokenClaims> {
  let claims: Record<string, unknown>;

  // @tbdhdev/auth-jwt checks the signature against the JWKS (refetched once for rotated keys), `crit`, exp, nbf and iat.
  try {
    claims = await verify(token, { algorithms: ALGORITHMS, jwks: checks.getKeys, clockTolerance: CLOCK_SKEW_SECONDS });
  } catch (error) {
    if (error instanceof JwtError) fail(`id_token ${error.message}`);

    throw error;
  }

  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];

  if (typeof claims.iss !== "string" || !checks.isIssuer(claims.iss, claims)) {
    fail(`id_token iss ${String(claims.iss)} is not an accepted issuer`);
  }

  if (!audience.includes(checks.clientId)) fail("id_token aud does not include this client");

  // OpenID Connect Core §3.1.3.7 step 4: several audiences need an azp naming this client.
  if (audience.length > 1 && claims.azp === undefined) fail("id_token has several audiences but no azp");

  if (claims.azp !== undefined && claims.azp !== checks.clientId) fail("id_token azp is another client");

  if (typeof claims.sub !== "string" || !claims.sub) fail("id_token has no sub");

  // @tbdhdev/auth-jwt checks exp and iat only when present; an id_token must have both.
  if (typeof claims.exp !== "number") fail("id_token has no exp");

  if (typeof claims.iat !== "number") fail("id_token has no iat");

  if (checks.nonce !== undefined && claims.nonce !== checks.nonce) fail("id_token nonce does not match");

  return claims as IdTokenClaims;
}

function fail(message: string): never {
  throw new OAuth2Error("invalid_id_token", message);
}
