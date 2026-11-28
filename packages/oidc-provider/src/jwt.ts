// shortcut: a minimal JWS (ES256/RS256) signer and verifier, duplicating part of @tbdhdev/auth-jwt so this package stays zero-dependency; switch if more algs are needed.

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

  return `${input}.${base64Url(new Uint8Array(signature))}`;
}

/** Returns the payload when the signature verifies against the key named by `kid` and `typ` matches, else undefined. */
export async function verifyJwt(
  keys: ImportedKey[],
  token: string,
  typ: string,
): Promise<Record<string, unknown> | undefined> {
  const [header = "", payload = "", signature = "", ...rest] = token.split(".");

  try {
    const { alg, kid, typ: actualTyp } = JSON.parse(decode(header));
    const key = keys.find((k) => k.kid === kid && k.alg === alg);

    if (rest.length || !key || actualTyp !== typ) return undefined;

    const valid = await crypto.subtle.verify(
      ALGORITHMS[alg]![1],
      key.publicKey,
      Uint8Array.from(atob(toBase64(signature)), (c) => c.charCodeAt(0)),
      encode(`${header}.${payload}`),
    );
    const claims: unknown = valid ? JSON.parse(decode(payload)) : undefined;

    return typeof claims === "object" && claims !== null ? (claims as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

export function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function encode(text: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(text);
}

function encodeJson(value: unknown): string {
  return base64Url(encode(JSON.stringify(value)));
}

function toBase64(value: string): string {
  return value.replace(/-/g, "+").replace(/_/g, "/");
}

function decode(segment: string): string {
  return new TextDecoder().decode(Uint8Array.from(atob(toBase64(segment)), (c) => c.charCodeAt(0)));
}
