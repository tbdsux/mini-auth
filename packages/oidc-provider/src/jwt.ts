// shortcut: a minimal JWS (ES256/RS256) signer and verifier; if more algs are needed, switch to @tbdhdev/auth-jwt, imported by relative path like @tbdhdev/auth-oauth does.
import { base64UrlDecode, base64UrlEncode, isObject } from "@tbdhdev/auth-core";

/** A private signing key as a JWK, with the `kid` published in the JWKS. */
export type SigningJwk = JsonWebKey & { kid: string };

export interface ImportedKey {
  kid: string;
  alg: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  /** The public half, as published at the JWKS endpoint. */
  publicJwk: Record<string, unknown>;
}

const ALGORITHMS: Record<string, [EcKeyImportParams | RsaHashedImportParams, EcdsaParams | Algorithm]> = {
  ES256: [
    { name: "ECDSA", namedCurve: "P-256" },
    { name: "ECDSA", hash: "SHA-256" },
  ],
  RS256: [{ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, { name: "RSASSA-PKCS1-v1_5" }],
};

/** The JWS alg of a key: its `alg`, or ES256 for P-256 and RS256 for RSA. Throws for anything else. */
export function algOf(jwk: SigningJwk): string {
  const alg = jwk.alg ?? (jwk.kty === "EC" && jwk.crv === "P-256" ? "ES256" : jwk.kty === "RSA" ? "RS256" : "");

  if (!Object.hasOwn(ALGORITHMS, alg)) throw new Error(`Key ${jwk.kid}: only ES256 and RS256 keys are supported`);

  if (!jwk.kid || !jwk.d) throw new Error("Signing keys must be private JWKs with a kid");

  return alg;
}

export async function importKeys(jwks: SigningJwk[]): Promise<ImportedKey[]> {
  return Promise.all(
    jwks.map(async (jwk) => {
      const alg = algOf(jwk);
      const { kty, crv, x, y, n, e, kid } = jwk;
      const publicJwk = { kty, crv, x, y, n, e, kid, alg, use: "sig" };
      const params = ALGORITHMS[alg]![0];
      const privateKey = await crypto.subtle.importKey("jwk", { ...jwk, key_ops: ["sign"] }, params, false, ["sign"]);
      const publicKey = await crypto.subtle.importKey("jwk", { kty, crv, x, y, n, e }, params, false, ["verify"]);

      return { kid, alg, privateKey, publicKey, publicJwk };
    }),
  );
}

export async function signJwt(key: ImportedKey, payload: Record<string, unknown>, typ = "JWT"): Promise<string> {
  const input = `${encodeJson({ alg: key.alg, kid: key.kid, typ })}.${encodeJson(payload)}`;
  const signature = await crypto.subtle.sign(ALGORITHMS[key.alg]![1], key.privateKey, encode(input));

  return `${input}.${base64UrlEncode(new Uint8Array(signature))}`;
}

/** Returns the payload when the signature verifies against the key named by `kid` and `typ` matches, else undefined. */
export async function verifyJwt(
  keys: ImportedKey[],
  token: string,
  typ: string,
): Promise<Record<string, unknown> | undefined> {
  const verified = await verifyWith(token, typ, ({ alg, kid }) => {
    return keys.find((key) => key.kid === kid && key.alg === alg)?.publicKey;
  });

  return verified?.payload;
}

/**
 * For DPoP proofs: verifies against the public JWK in the token's own `jwk` header.
 * Returns that JWK (checked to hold no private part) and the payload, else undefined.
 */
export async function verifyEmbeddedJwk(
  token: string,
  typ: string,
): Promise<{ jwk: Record<string, unknown>; payload: Record<string, unknown> } | undefined> {
  const verified = await verifyWith(token, typ, ({ alg, jwk }) => {
    // A private key in the header would mean the client leaked it.
    if (!isObject(jwk) || "d" in jwk) return undefined;

    const { kty, crv, x, y, n, e } = jwk;

    return crypto.subtle.importKey("jwk", { kty, crv, x, y, n, e } as JsonWebKey, ALGORITHMS[alg]![0], false, [
      "verify",
    ]);
  });

  return verified && { jwk: verified.header.jwk as Record<string, unknown>, payload: verified.payload };
}

async function verifyWith(
  token: string,
  typ: string,
  keyFor: (header: Record<string, unknown> & { alg: string }) => CryptoKey | undefined | Promise<CryptoKey | undefined>,
): Promise<{ header: Record<string, unknown>; payload: Record<string, unknown> } | undefined> {
  const [header = "", payload = "", signature = "", ...rest] = token.split(".");

  try {
    const parsed: unknown = JSON.parse(decode(header));

    // hasOwn, so an alg like "constructor" never reaches ALGORITHMS' prototype.
    if (rest.length || !isObject(parsed) || parsed.typ !== typ || typeof parsed.alg !== "string") return undefined;

    // RFC 7515 §4.1.11: `crit` names extensions that must be understood, and none are.
    if (!Object.hasOwn(ALGORITHMS, parsed.alg) || parsed.crit !== undefined) return undefined;

    const { alg } = parsed;
    const key = await keyFor({ ...parsed, alg });

    if (!key) return undefined;

    const valid = await crypto.subtle.verify(
      ALGORITHMS[alg]![1],
      key,
      base64UrlDecode(signature),
      encode(`${header}.${payload}`),
    );
    const claims: unknown = valid ? JSON.parse(decode(payload)) : undefined;

    return isObject(claims) ? { header: parsed, payload: claims } : undefined;
  } catch {
    return undefined;
  }
}

export function encode(text: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(text);
}

function encodeJson(value: unknown): string {
  return base64UrlEncode(encode(JSON.stringify(value)));
}

function decode(segment: string): string {
  return new TextDecoder().decode(base64UrlDecode(segment));
}
