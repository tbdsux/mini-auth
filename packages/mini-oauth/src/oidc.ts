import { isObject, OAuth2Error } from "./errors.ts";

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

type KeyAlgorithm = RsaHashedImportParams | EcKeyImportParams | Algorithm;
type VerifyAlgorithm = RsaPssParams | EcdsaParams | Algorithm;

// Asymmetric JWS algorithms only: "none" and HMAC are rejected.
const eddsa: [KeyAlgorithm, VerifyAlgorithm] = [{ name: "Ed25519" }, { name: "Ed25519" }];

// RFC 9864 names EdDSA over Ed25519 "Ed25519"; a JWK may say either, so they share one entry.
const ALGORITHMS: Record<string, [KeyAlgorithm, VerifyAlgorithm]> = { EdDSA: eddsa, Ed25519: eddsa };

for (const bits of [256, 384, 512]) {
  const hash = `SHA-${bits}`;

  ALGORITHMS[`RS${bits}`] = [{ name: "RSASSA-PKCS1-v1_5", hash }, { name: "RSASSA-PKCS1-v1_5" }];
  ALGORITHMS[`PS${bits}`] = [
    { name: "RSA-PSS", hash },
    { name: "RSA-PSS", saltLength: bits / 8 },
  ];
  ALGORITHMS[`ES${bits}`] = [
    { name: "ECDSA", namedCurve: bits === 512 ? "P-521" : `P-${bits}` },
    { name: "ECDSA", hash },
  ];
}

/** Verifies an id_token's signature and claims per OpenID Connect Core §3.1.3.7. */
export async function checkIdToken(token: string, checks: IdTokenChecks): Promise<IdTokenClaims> {
  const [encodedHeader = "", encodedPayload = "", encodedSignature = "", ...rest] = token.split(".");

  if (rest.length || !encodedSignature) fail("id_token is not a signed JWT");

  const header = decodeJson(encodedHeader);
  const claims = decodeJson(encodedPayload);
  const alg = String(header.alg);
  const algorithm = algorithmFor(alg);

  if (!algorithm) fail(`Unsupported id_token alg ${alg}`);

  if (header.crit !== undefined) fail("id_token crit header parameters are not supported");

  const data = new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`);
  const signature = decodeBase64Url(encodedSignature);

  const verifies = async (keys: Jwk[]): Promise<boolean> => {
    const matching = keys.filter(
      (k) =>
        typeof k === "object" &&
        k !== null &&
        k.use !== "enc" &&
        (k.key_ops === undefined || (Array.isArray(k.key_ops) && k.key_ops.includes("verify"))) &&
        (!header.kid || k.kid === header.kid) &&
        (!k.alg || algorithmFor(k.alg) === algorithm),
    );

    for (const { kty, n, e, crv, x, y } of matching) {
      try {
        const key = await crypto.subtle.importKey("jwk", { kty, n, e, crv, x, y }, algorithm[0], false, ["verify"]);

        if (await crypto.subtle.verify(algorithm[1], key, signature, data)) return true;
      } catch {
        // Key type doesn't fit this alg; try the next one.
      }
    }

    return false;
  };

  const cached = await checks.getKeys(false);

  // No cached key verifies: the issuer may have rotated keys, even under the same or no kid.
  if (!(await verifies(cached))) {
    const fresh = await checks.getKeys(true);

    if (fresh === cached || !(await verifies(fresh))) fail("id_token signature is invalid or its key is unknown");
  }

  const now = Date.now() / 1000;
  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];

  if (typeof claims.iss !== "string" || !checks.isIssuer(claims.iss, claims)) {
    fail(`id_token iss ${String(claims.iss)} is not an accepted issuer`);
  }

  if (!audience.includes(checks.clientId)) fail("id_token aud does not include this client");

  // OpenID Connect Core §3.1.3.7 step 4: several audiences need an azp naming this client.
  if (audience.length > 1 && claims.azp === undefined) fail("id_token has several audiences but no azp");

  if (claims.azp !== undefined && claims.azp !== checks.clientId) fail("id_token azp is another client");

  if (typeof claims.sub !== "string" || !claims.sub) fail("id_token has no sub");

  if (typeof claims.exp !== "number" || claims.exp + CLOCK_SKEW_SECONDS < now) fail("id_token is expired");

  if (typeof claims.iat !== "number") fail("id_token has no iat");

  if (typeof claims.nbf === "number" && claims.nbf - CLOCK_SKEW_SECONDS > now) fail("id_token is not valid yet");

  if (checks.nonce !== undefined && claims.nonce !== checks.nonce) fail("id_token nonce does not match");

  return claims as IdTokenClaims;
}

function algorithmFor(alg: string): [KeyAlgorithm, VerifyAlgorithm] | undefined {
  return Object.hasOwn(ALGORITHMS, alg) ? ALGORITHMS[alg] : undefined;
}

function decodeJson(segment: string): Record<string, unknown> {
  let value: unknown;

  try {
    value = JSON.parse(new TextDecoder().decode(decodeBase64Url(segment)));
  } catch {
    fail("id_token is malformed");
  }

  if (!isObject(value)) fail("id_token is malformed");

  return value;
}

function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> {
  // atob also takes "+", "/", "=" and whitespace, which would let one token be written several ways.
  if (!/^[\w-]*$/.test(value)) fail("id_token is malformed");

  try {
    return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  } catch {
    fail("id_token is malformed");
  }
}

function fail(message: string): never {
  throw new OAuth2Error("invalid_id_token", message);
}
