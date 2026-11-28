import { type CborValue, decodeCbor } from "./cbor.ts";

/** A registration or authentication response that failed verification. */
export class PasskeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PasskeyError";
  }
}

export type UserVerification = "required" | "preferred" | "discouraged";

export interface CredentialDescriptor {
  /** base64url credential id. */
  id: string;
  transports?: string[];
}

export interface RegistrationOptionsInput {
  rpId: string;
  rpName: string;
  /** `id` is your stable user id (at most 64 bytes, no personal data); it is sent as its UTF-8 bytes. */
  user: { id: string; name: string; displayName?: string };
  /** The user's existing credentials, so the same authenticator is not registered twice. */
  excludeCredentials?: CredentialDescriptor[];
  /** Defaults to `"required"`; anything else needs `requireUserVerification: false` when verifying. */
  userVerification?: UserVerification;
  /** Milliseconds. */
  timeout?: number;
}

/** `PublicKeyCredentialCreationOptionsJSON`, for `PublicKeyCredential.parseCreationOptionsFromJSON`. */
export interface CreationOptionsJSON {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: { type: "public-key"; alg: number }[];
  timeout?: number;
  excludeCredentials: { type: "public-key"; id: string; transports?: string[] }[];
  authenticatorSelection: { residentKey: "preferred"; userVerification: UserVerification };
  attestation: "none";
}

export interface AuthenticationOptionsInput {
  rpId: string;
  /** Leave empty for discoverable credentials (the browser lists the user's passkeys). */
  allowCredentials?: CredentialDescriptor[];
  /** Defaults to `"required"`; anything else needs `requireUserVerification: false` when verifying. */
  userVerification?: UserVerification;
  /** Milliseconds. */
  timeout?: number;
}

/** `PublicKeyCredentialRequestOptionsJSON`, for `PublicKeyCredential.parseRequestOptionsFromJSON`. */
export interface RequestOptionsJSON {
  challenge: string;
  rpId: string;
  allowCredentials: { type: "public-key"; id: string; transports?: string[] }[];
  userVerification: UserVerification;
  timeout?: number;
}

/** `credential.toJSON()` of a `navigator.credentials.create()` result. */
export interface RegistrationResponse {
  id: string;
  type: string;
  response: { clientDataJSON: string; attestationObject: string; transports?: string[] };
}

/** `credential.toJSON()` of a `navigator.credentials.get()` result. */
export interface AuthenticationResponse {
  id: string;
  type: string;
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string | null };
}

export interface Expected {
  /** The challenge from the options, as saved in the user's session. */
  challenge: string;
  /** e.g. `https://example.com`. */
  origin: string;
  rpId: string;
  /** Defaults to true. */
  requireUserVerification?: boolean;
}

/** What to store after registration. Every field is JSON-safe. */
export interface Credential {
  /** base64url credential id. */
  credentialId: string;
  /** base64url COSE public key. */
  publicKey: string;
  /** COSE algorithm: -7 (ES256), -257 (RS256) or -8 (EdDSA). */
  algorithm: number;
  signCount: number;
  transports: string[];
}

export type StoredCredential = Pick<Credential, "credentialId" | "publicKey" | "signCount">;

const ES256 = -7;
const RS256 = -257;
const EDDSA = -8;
const UP = 0x01;
const UV = 0x04;
const AT = 0x40;
const ED = 0x80;

/** Options for `navigator.credentials.create()`. Save `challenge` in the user's session. */
export function registrationOptions(input: RegistrationOptionsInput): CreationOptionsJSON {
  const userId = new TextEncoder().encode(input.user.id);

  if (userId.length === 0 || userId.length > 64) throw new Error("user.id must be 1 to 64 bytes");

  return {
    challenge: randomChallenge(),
    rp: { id: input.rpId, name: input.rpName },
    user: { id: base64url(userId), name: input.user.name, displayName: input.user.displayName ?? input.user.name },
    pubKeyCredParams: [EDDSA, ES256, RS256].map((alg) => ({ type: "public-key" as const, alg })),
    timeout: input.timeout,
    excludeCredentials: descriptors(input.excludeCredentials),
    authenticatorSelection: { residentKey: "preferred", userVerification: input.userVerification ?? "required" },
    attestation: "none",
  };
}

/** Options for `navigator.credentials.get()`. Save `challenge` in the user's session. */
export function authenticationOptions(input: AuthenticationOptionsInput): RequestOptionsJSON {
  return {
    challenge: randomChallenge(),
    rpId: input.rpId,
    allowCredentials: descriptors(input.allowCredentials),
    userVerification: input.userVerification ?? "required",
    timeout: input.timeout,
  };
}

/**
 * Verifies a registration and returns the credential to store.
 * Only the `none` attestation format is accepted (the options request it): attestation statements are not verified.
 */
export async function verifyRegistration(response: RegistrationResponse, expected: Expected): Promise<Credential> {
  if (response?.type !== "public-key") throw new PasskeyError("not a public-key credential");

  await checkClientData(response.response?.clientDataJSON, "webauthn.create", expected);
  const attestation = decode(response.response.attestationObject, "attestationObject");
  const { value, end } = cbor(attestation, 0);

  if (!(value instanceof Map) || end !== attestation.length) throw new PasskeyError("invalid attestationObject");

  const fmt = value.get("fmt");
  const attStmt = value.get("attStmt");
  const authData = value.get("authData");

  if (fmt !== "none") throw new PasskeyError(`unsupported attestation format ${JSON.stringify(fmt)}, only "none"`);

  if (!(attStmt instanceof Map) || attStmt.size > 0)
    throw new PasskeyError("none attestation must have an empty attStmt");

  if (!(authData instanceof Uint8Array)) throw new PasskeyError("invalid authData");

  const { flags, signCount } = await checkAuthData(authData, expected);

  if (!(flags & AT) || authData.length < 55) throw new PasskeyError("no attested credential data");

  // After the 37-byte header: 16-byte AAGUID, 2-byte id length, id, COSE public key.
  const idLength = (authData[53]! << 8) | authData[54]!;
  const idEnd = 55 + idLength;

  // WebAuthn §7.1: a credential id is 1 to 1023 bytes.
  if (idLength < 1 || idLength > 1023) throw new PasskeyError("invalid credential id length");

  const keyEnd = cbor(authData, idEnd).end;

  // Only extensions may follow the public key, and only when the ED flag says so.
  if (!(flags & ED) && keyEnd !== authData.length) throw new PasskeyError("unexpected bytes after the public key");

  const credentialId = base64url(authData.subarray(55, idEnd));
  const publicKey = authData.slice(idEnd, keyEnd);

  if (credentialId !== response.id) throw new PasskeyError("credential id does not match authData");

  const { algorithm } = await importCoseKey(publicKey);
  const transports = response.response.transports;

  return {
    credentialId,
    publicKey: base64url(publicKey),
    algorithm,
    signCount,
    transports: Array.isArray(transports) ? transports.filter((t) => typeof t === "string") : [],
  };
}

/**
 * Verifies an authentication against the stored credential whose id is `response.id`.
 * Returns the new sign count to store.
 */
export async function verifyAuthentication(
  response: AuthenticationResponse,
  expected: Expected,
  credential: StoredCredential,
): Promise<number> {
  if (response?.type !== "public-key") throw new PasskeyError("not a public-key credential");

  if (response.id !== credential.credentialId) throw new PasskeyError("credential id does not match");

  const clientData = await checkClientData(response.response?.clientDataJSON, "webauthn.get", expected);
  const authData = decode(response.response.authenticatorData, "authenticatorData");
  const { signCount } = await checkAuthData(authData, expected);
  const { key, algorithm } = await importCoseKey(decode(credential.publicKey, "publicKey"));
  const signature = decode(response.response.signature, "signature");
  const data = new Uint8Array([...authData, ...(await sha256(clientData))]);
  // ECDSA signatures are DER-encoded; WebCrypto wants raw r||s.
  const valid =
    algorithm === ES256
      ? await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(signature), data)
      : await crypto.subtle.verify(key.algorithm, key, signature, data);

  if (!valid) throw new PasskeyError("invalid signature");

  // Authenticators without a counter (most synced passkeys) always send 0.
  if ((signCount || credential.signCount) && signCount <= credential.signCount) {
    throw new PasskeyError("sign count did not increase, the authenticator may be cloned");
  }

  return signCount;
}

async function checkClientData(encoded: unknown, type: string, expected: Expected): Promise<Uint8Array<ArrayBuffer>> {
  if (!expected.challenge) throw new PasskeyError("missing expected challenge");

  const raw = decode(encoded, "clientDataJSON");
  let data: Record<string, unknown>;

  try {
    data = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    throw new PasskeyError("invalid clientDataJSON");
  }

  if (data?.type !== type) throw new PasskeyError(`clientData type is not ${type}`);

  if (data.challenge !== expected.challenge) throw new PasskeyError("challenge mismatch");

  if (data.origin !== expected.origin) throw new PasskeyError("origin mismatch");

  if (data.crossOrigin === true) throw new PasskeyError("cross-origin requests are not allowed");

  return raw;
}

async function checkAuthData(authData: Uint8Array, expected: Expected): Promise<{ flags: number; signCount: number }> {
  if (authData.length < 37) throw new PasskeyError("authData too short");

  const rpIdHash = await sha256(new TextEncoder().encode(expected.rpId));

  if (rpIdHash.some((byte, i) => byte !== authData[i])) throw new PasskeyError("rpId mismatch");

  const flags = authData[32]!;

  if (!(flags & UP)) throw new PasskeyError("user not present");

  if ((expected.requireUserVerification ?? true) && !(flags & UV)) throw new PasskeyError("user not verified");

  return { flags, signCount: new DataView(authData.buffer, authData.byteOffset).getUint32(33) };
}

async function importCoseKey(cose: Uint8Array<ArrayBuffer>): Promise<{ key: CryptoKey; algorithm: number }> {
  const { value: k } = cbor(cose, 0);

  if (!(k instanceof Map)) throw new PasskeyError("invalid public key");

  const [kty, alg, a, b, c] = [1, 3, -1, -2, -3].map((label) => k.get(label));
  let jwk: JsonWebKey;
  let params: EcKeyImportParams | RsaHashedImportParams | Algorithm;

  if (alg === ES256 && kty === 2 && a === 1 && b instanceof Uint8Array && c instanceof Uint8Array) {
    jwk = { kty: "EC", crv: "P-256", x: base64url(b), y: base64url(c) };
    params = { name: "ECDSA", namedCurve: "P-256" };
  } else if (alg === RS256 && kty === 3 && a instanceof Uint8Array && a.length >= 256 && b instanceof Uint8Array) {
    jwk = { kty: "RSA", n: base64url(a), e: base64url(b) };
    params = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  } else if (alg === EDDSA && kty === 1 && a === 6 && b instanceof Uint8Array) {
    jwk = { kty: "OKP", crv: "Ed25519", x: base64url(b) };
    params = { name: "Ed25519" };
  } else {
    throw new PasskeyError(`unsupported public key (alg ${String(alg)})`);
  }

  try {
    return { key: await crypto.subtle.importKey("jwk", jwk, params, false, ["verify"]), algorithm: alg as number };
  } catch {
    throw new PasskeyError("invalid public key");
  }
}

/** DER `SEQUENCE { INTEGER r, INTEGER s }` to the 64-byte r||s of a P-256 signature. */
function derToRaw(der: Uint8Array): Uint8Array<ArrayBuffer> {
  const raw = new Uint8Array(64);
  let pos = 2;

  if (der[0] !== 0x30 || der[1] !== der.length - 2) throw new PasskeyError("invalid ECDSA signature");

  for (const offset of [0, 32]) {
    if (der[pos] !== 0x02) throw new PasskeyError("invalid ECDSA signature");

    const length = der[pos + 1] ?? 0;
    let int = der.subarray(pos + 2, pos + 2 + length);

    pos += 2 + length;

    // DER adds a leading zero to keep a high-bit integer positive.
    while (int.length > 32 && int[0] === 0) int = int.subarray(1);

    if (int.length > 32) throw new PasskeyError("invalid ECDSA signature");

    raw.set(int, offset + 32 - int.length);
  }

  if (pos !== der.length) throw new PasskeyError("invalid ECDSA signature");

  return raw;
}

function descriptors(list: CredentialDescriptor[] = []): CreationOptionsJSON["excludeCredentials"] {
  return list.map(({ id, transports }) => ({ type: "public-key" as const, id, transports }));
}

function cbor(bytes: Uint8Array<ArrayBuffer>, start: number): { value: CborValue; end: number } {
  try {
    return decodeCbor(bytes, start);
  } catch (error) {
    throw new PasskeyError(error instanceof Error ? error.message : "invalid CBOR");
  }
}

async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

function randomChallenge(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decode(value: unknown, name: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || !/^[\w-]*$/.test(value)) throw new PasskeyError(`invalid ${name}`);

  try {
    return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  } catch {
    throw new PasskeyError(`invalid ${name}`);
  }
}
