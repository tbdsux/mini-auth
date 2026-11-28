/** A JWT's claims. Registered claims are typed; everything else is `unknown`. */
export interface JwtPayload {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  [claim: string]: unknown;
}

export interface JwtHeader {
  alg: string;
  kid?: string;
  typ?: string;
  [param: string]: unknown;
}

export type Jwk = JsonWebKey & { kid?: string };

/** Returns signing keys; `refresh` asks for a fresh copy (see `createRemoteJwks`). */
export type JwksSource = (refresh: boolean) => Promise<Jwk[]>;

/** A `CryptoKey`, a JWK, or a string HMAC secret. */
export type JwtKey = CryptoKey | Jwk | string;

export type Alg =
  | "HS256"
  | "HS384"
  | "HS512"
  | "RS256"
  | "RS384"
  | "RS512"
  | "PS256"
  | "PS384"
  | "PS512"
  | "ES256"
  | "ES384"
  | "ES512"
  | "EdDSA"
  | "Ed25519";

export interface VerifyOptions {
  /** Accepted `alg` values. Required: a token's own header never picks the algorithm. */
  algorithms: Alg[];
  /** The key to verify with. Give either `key` or `jwks`. */
  key?: JwtKey;
  /** A key set, or a source such as `createRemoteJwks(url)` that is refreshed once when no key verifies. */
  jwks?: Jwk[] | JwksSource;
  /** Accepted `iss` values; when set, `iss` must be one of them. */
  issuer?: string | string[];
  /** When set, `aud` must include one of these. */
  audience?: string | string[];
  /** Seconds of leeway for `exp`, `nbf` and `iat`. Default 0. */
  clockTolerance?: number;
  /** The time to check `exp`, `nbf` and `iat` against. Default: now. */
  now?: Date;
}

export interface SignOptions {
  alg: Alg;
  kid?: string;
  /** Sets `exp` this many seconds from now. */
  expiresIn?: number;
}

export class JwtError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JwtError";
  }
}

type KeyAlgorithm = RsaHashedImportParams | EcKeyImportParams | HmacImportParams | Algorithm;
type SignAlgorithm = RsaPssParams | EcdsaParams | { name: string };

// "none" is never in this table, so it is always rejected.
const eddsa: [KeyAlgorithm, SignAlgorithm] = [{ name: "Ed25519" }, { name: "Ed25519" }];

// RFC 9864 names EdDSA over Ed25519 "Ed25519"; a JWK may say either, so they share one entry.
const ALGORITHMS: Record<string, [KeyAlgorithm, SignAlgorithm]> = { EdDSA: eddsa, Ed25519: eddsa };

for (const bits of [256, 384, 512]) {
  const hash = `SHA-${bits}`;

  ALGORITHMS[`HS${bits}`] = [{ name: "HMAC", hash }, { name: "HMAC" }];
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

/** Verifies a JWT's signature and claims and returns its claims. Throws a `JwtError` if any check fails. */
export async function verify<T extends JwtPayload = JwtPayload>(token: string, options: VerifyOptions): Promise<T> {
  const { header, payload: claims, data, signature } = split(token);
  const { alg } = header;
  const algorithm = options.algorithms.includes(alg as Alg) ? algorithmFor(alg) : undefined;

  if (!algorithm) fail(`alg ${alg} is not allowed`);

  if (header.crit !== undefined) fail("crit header parameters are not supported");

  const verifies = async (keys: JwtKey[]): Promise<boolean> => {
    for (const key of keys) {
      try {
        if (await crypto.subtle.verify(algorithm[1], await importKey(key, algorithm[0], "verify"), signature, data)) {
          return true;
        }
      } catch {
        // Key type doesn't fit this alg; try the next one.
      }
    }

    return false;
  };

  const { key, jwks } = options;

  if (key !== undefined) {
    if (!(await verifies([key]))) fail("signature is invalid");
  } else if (jwks) {
    const getKeys: JwksSource = Array.isArray(jwks) ? async () => jwks : jwks;
    const matching = (keys: Jwk[]) =>
      keys.filter(
        (k) =>
          typeof k === "object" &&
          k !== null &&
          k.use !== "enc" &&
          (k.key_ops === undefined || (Array.isArray(k.key_ops) && k.key_ops.includes("verify"))) &&
          (!header.kid || k.kid === header.kid) &&
          (!k.alg || algorithmFor(k.alg) === algorithm),
      );
    const cached = await getKeys(false);

    // No cached key verifies: the issuer may have rotated keys, even under the same or no kid.
    if (!(await verifies(matching(cached)))) {
      const fresh = await getKeys(true);

      if (fresh === cached || !(await verifies(matching(fresh)))) fail("signature is invalid or its key is unknown");
    }
  } else {
    throw new TypeError("verify needs a key or jwks");
  }

  const now = (options.now?.getTime() ?? Date.now()) / 1000;
  const tolerance = options.clockTolerance ?? 0;

  // NaN would make every time check pass.
  if (!(tolerance >= 0 && Number.isFinite(tolerance)))
    throw new TypeError("clockTolerance must be a non-negative number");

  for (const name of ["exp", "nbf", "iat"]) {
    if (claims[name] !== undefined && typeof claims[name] !== "number") fail(`${name} is not a number`);
  }

  if (typeof claims.exp === "number" && claims.exp + tolerance <= now) fail("token is expired");

  if (typeof claims.nbf === "number" && claims.nbf - tolerance > now) fail("token is not valid yet");

  if (typeof claims.iat === "number" && claims.iat - tolerance > now) fail("token is issued in the future");

  if (options.issuer !== undefined && !list(options.issuer).includes(claims.iss)) {
    fail(`iss ${String(claims.iss)} is not accepted`);
  }

  if (options.audience !== undefined) {
    const audience = list(claims.aud);

    if (!list(options.audience).some((aud) => audience.includes(aud))) fail("aud is not accepted");
  }

  return claims as T;
}

/** Signs `payload` as a compact JWS. */
export async function sign(payload: JwtPayload, key: JwtKey, options: SignOptions): Promise<string> {
  const { alg, kid, expiresIn } = options;
  const algorithm = algorithmFor(alg);

  if (!algorithm) throw new TypeError(`Unsupported alg ${alg}`);

  if (expiresIn !== undefined && !Number.isFinite(expiresIn)) throw new TypeError("expiresIn must be a number");

  const header: JwtHeader = kid === undefined ? { alg, typ: "JWT" } : { alg, typ: "JWT", kid };
  const claims = expiresIn === undefined ? payload : { ...payload, exp: Math.floor(Date.now() / 1000) + expiresIn };
  const data = `${encodeJson(header)}.${encodeJson(claims)}`;
  const signature = await crypto.subtle.sign(
    algorithm[1],
    await importKey(key, algorithm[0], "sign"),
    new TextEncoder().encode(data),
  );

  return `${data}.${encodeBase64Url(new Uint8Array(signature))}`;
}

/** Decodes a JWT WITHOUT verifying it: never trust the result. Use `verify` for that. */
export function decodeUnverified<T extends JwtPayload = JwtPayload>(token: string): { header: JwtHeader; payload: T } {
  const { header, payload } = split(token);

  return { header, payload: payload as T };
}

function split(token: string) {
  const [encodedHeader = "", encodedPayload = "", encodedSignature = "", ...rest] = token.split(".");

  if (rest.length || !encodedSignature) fail("token is not a signed JWT");

  const header = decodeJson(encodedHeader);

  if (typeof header.alg !== "string") fail("token has no alg");

  return {
    header: header as JwtHeader,
    payload: decodeJson(encodedPayload) as JwtPayload,
    data: new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`),
    signature: decodeBase64Url(encodedSignature),
  };
}

function algorithmFor(alg: string): [KeyAlgorithm, SignAlgorithm] | undefined {
  return Object.hasOwn(ALGORITHMS, alg) ? ALGORITHMS[alg] : undefined;
}

function importKey(key: JwtKey, algorithm: KeyAlgorithm, usage: "sign" | "verify"): Promise<CryptoKey> {
  if (key instanceof CryptoKey) return Promise.resolve(key);

  if (typeof key === "string")
    return crypto.subtle.importKey("raw", new TextEncoder().encode(key), algorithm, false, [usage]);

  // Only key material: a JWK's alg, use or key_ops may not match how Web Crypto names the algorithm.
  const { kty, crv, n, e, x, y, k, d, p, q, dp, dq, qi } = key;

  return crypto.subtle.importKey("jwk", { kty, crv, n, e, x, y, k, d, p, q, dp, dq, qi }, algorithm, false, [usage]);
}

function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [value];
}

function encodeJson(value: object): string {
  return encodeBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

function decodeJson(segment: string): Record<string, unknown> {
  let value: unknown;

  try {
    value = JSON.parse(new TextDecoder().decode(decodeBase64Url(segment)));
  } catch {
    fail("token is malformed");
  }

  if (typeof value !== "object" || value === null || Array.isArray(value)) fail("token is malformed");

  return value as Record<string, unknown>;
}

function encodeBase64Url(bytes: Uint8Array): string {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> {
  // atob also takes "+", "/", "=" and whitespace, which would let one token be written several ways.
  if (!/^[\w-]*$/.test(value)) fail("token is malformed");

  try {
    return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  } catch {
    fail("token is malformed");
  }
}

function fail(message: string): never {
  throw new JwtError(message);
}
