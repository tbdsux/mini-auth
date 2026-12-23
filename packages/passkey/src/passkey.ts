import { base64UrlDecode, base64UrlEncode, randomToken, sha256 } from "@tbdhdev/auth-core";
import { type CborValue, decodeCbor } from "./cbor.ts";

/** A registration or authentication response that failed verification. */
export class PasskeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PasskeyError";
  }
}

export type UserVerification = "required" | "preferred" | "discouraged";

/**
 * A row of Better Auth's `passkey` table. `verifyRegistration` builds every field but `userId` and `name`, which the
 * app adds. Only the layout is Better Auth's: `publicKey` is this library's base64url COSE key.
 */
export interface Passkey {
  id: string;
  name?: string | null;
  /** base64url COSE public key; it holds the algorithm. */
  publicKey: string;
  userId: string;
  /** base64url credential id, what a sign-in response's `id` is looked up by. */
  credentialID: string;
  /** The authenticator's sign count. */
  counter: number;
  /** `"multiDevice"` when the passkey can be synced or backed up (the BE flag), else `"singleDevice"`. */
  deviceType: "singleDevice" | "multiDevice";
  /** Whether the passkey is backed up right now (the BS flag). */
  backedUp: boolean;
  /** Comma-separated, e.g. `"internal,hybrid"`. */
  transports?: string | null;
  createdAt?: Date | null;
  /** The authenticator model's UUID; all zeros when it does not say. */
  aaguid?: string | null;
}

/** What `verifyRegistration` returns. */
export interface Registration {
  /** The new `passkey` row: add `userId` and `name`, then insert it. */
  passkey: Omit<Passkey, "userId" | "name"> & { transports: string; createdAt: Date; aaguid: string };
  /**
   * Only for a `packed` attestation: its signature and certificate fields are checked, its trust is not (see the README).
   * `aaguid` is the authenticator model's UUID; `x5c` holds the base64url DER certificates, empty for self attestation.
   */
  attestation?: { fmt: "packed"; aaguid: string; x5c: string[] };
}

export interface RegistrationOptionsInput {
  rpId: string;
  rpName: string;
  /** `id` is your stable user id (at most 64 bytes, no personal data); it is sent as its UTF-8 bytes. */
  user: { id: string; name: string; displayName?: string };
  /** The user's existing passkeys, so the same authenticator is not registered twice. */
  excludeCredentials?: Pick<Passkey, "credentialID" | "transports">[];
  /** Defaults to `"required"`; anything else needs `requireUserVerification: false` when verifying. */
  userVerification?: UserVerification;
  /** Milliseconds. */
  timeout?: number;
  /** Defaults to `"none"`. `"direct"` asks for the authenticator's attestation, to learn its model (see the README). */
  attestation?: "none" | "direct";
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
  attestation: "none" | "direct";
}

export interface AuthenticationOptionsInput {
  rpId: string;
  /** Leave empty for discoverable credentials (the browser lists the user's passkeys). */
  allowCredentials?: Pick<Passkey, "credentialID" | "transports">[];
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

const ES256 = -7;
const RS256 = -257;
const EDDSA = -8;
const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const BS = 0x10;
const AT = 0x40;
const ED = 0x80;
// OIDs as hex DER contents: 2.5.29.19 basicConstraints and 1.3.6.1.4.1.45724.1.1.4 id-fido-gen-ce-aaguid.
const BASIC_CONSTRAINTS = "551d13";
const AAGUID_EXTENSION = "2b0601040182e51c010104";

const KEY_PARAMS: Record<number, EcKeyImportParams | RsaHashedImportParams | Algorithm> = {
  [ES256]: { name: "ECDSA", namedCurve: "P-256" },
  [RS256]: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
  [EDDSA]: { name: "Ed25519" },
};

/** Options for `navigator.credentials.create()`. Save `challenge` in the user's session. */
export function registrationOptions(input: RegistrationOptionsInput): CreationOptionsJSON {
  const userId = new TextEncoder().encode(input.user.id);

  if (userId.length === 0 || userId.length > 64) throw new Error("user.id must be 1 to 64 bytes");

  return {
    challenge: randomToken(),
    rp: { id: input.rpId, name: input.rpName },
    user: {
      id: base64UrlEncode(userId),
      name: input.user.name,
      displayName: input.user.displayName ?? input.user.name,
    },
    pubKeyCredParams: [EDDSA, ES256, RS256].map((alg) => ({ type: "public-key" as const, alg })),
    timeout: input.timeout,
    excludeCredentials: descriptors(input.excludeCredentials),
    authenticatorSelection: { residentKey: "preferred", userVerification: input.userVerification ?? "required" },
    attestation: input.attestation ?? "none",
  };
}

/** Options for `navigator.credentials.get()`. Save `challenge` in the user's session. */
export function authenticationOptions(input: AuthenticationOptionsInput): RequestOptionsJSON {
  return {
    challenge: randomToken(),
    rpId: input.rpId,
    allowCredentials: descriptors(input.allowCredentials),
    userVerification: input.userVerification ?? "required",
    timeout: input.timeout,
  };
}

/**
 * Verifies a registration and returns the `passkey` row to store.
 * Accepts the `none` and `packed` attestation formats. A packed statement is verified, but whether its certificate
 * chains to a trusted root is left to you: see `Registration.attestation`.
 */
export async function verifyRegistration(response: RegistrationResponse, expected: Expected): Promise<Registration> {
  if (response?.type !== "public-key") throw new PasskeyError("not a public-key credential");

  const clientData = await checkClientData(response.response?.clientDataJSON, "webauthn.create", expected);
  const attestation = decode(response.response.attestationObject, "attestationObject");
  const { value, end } = cbor(attestation, 0);

  if (!(value instanceof Map) || end !== attestation.length) throw new PasskeyError("invalid attestationObject");

  const fmt = value.get("fmt");
  const attStmt = value.get("attStmt");
  const authData = value.get("authData");

  if (fmt !== "none" && fmt !== "packed") {
    throw new PasskeyError(`unsupported attestation format ${JSON.stringify(fmt)}, only "none" and "packed"`);
  }

  if (!(attStmt instanceof Map)) throw new PasskeyError("invalid attStmt");

  if (fmt === "none" && attStmt.size > 0) throw new PasskeyError("none attestation must have an empty attStmt");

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

  const credentialID = base64UrlEncode(authData.subarray(55, idEnd));
  const publicKey = authData.slice(idEnd, keyEnd);

  if (credentialID !== response.id) throw new PasskeyError("credential id does not match authData");

  const { key, algorithm } = await importCoseKey(publicKey);
  const transports = response.response.transports;
  // As a UUID, the form the FIDO Metadata Service uses.
  const aaguid = hex(authData.subarray(37, 53)).replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-");

  const registration: Registration = {
    passkey: {
      id: crypto.randomUUID(),
      credentialID,
      publicKey: base64UrlEncode(publicKey),
      counter: signCount,
      deviceType: flags & BE ? "multiDevice" : "singleDevice",
      backedUp: Boolean(flags & BS),
      transports: Array.isArray(transports) ? transports.filter((t) => typeof t === "string").join(",") : "",
      aaguid,
      createdAt: new Date(),
    },
  };

  if (fmt === "packed") {
    registration.attestation = { fmt, aaguid, x5c: await verifyPacked(attStmt, authData, clientData, key, algorithm) };
  }

  return registration;
}

/**
 * Verifies an authentication against the stored passkey whose `credentialID` is `response.id`.
 * Returns the new `counter` to store.
 */
export async function verifyAuthentication(
  response: AuthenticationResponse,
  expected: Expected,
  passkey: Pick<Passkey, "credentialID" | "publicKey" | "counter">,
): Promise<number> {
  if (response?.type !== "public-key") throw new PasskeyError("not a public-key credential");

  if (response.id !== passkey.credentialID) throw new PasskeyError("credential id does not match");

  const clientData = await checkClientData(response.response?.clientDataJSON, "webauthn.get", expected);
  const authData = decode(response.response.authenticatorData, "authenticatorData");
  const { flags, signCount } = await checkAuthData(authData, expected);

  // Only extensions may follow the 37-byte header, and only when the ED flag says so.
  if (!(flags & ED) && authData.length !== 37) throw new PasskeyError("unexpected bytes after authData");

  const { key, algorithm } = await importCoseKey(decode(passkey.publicKey, "publicKey"));
  const signature = decode(response.response.signature, "signature");
  const data = new Uint8Array([...authData, ...(await sha256(clientData))]);

  if (!(await verifySignature(key, algorithm, signature, data))) throw new PasskeyError("invalid signature");

  // Authenticators without a counter (most synced passkeys) always send 0.
  if ((signCount || passkey.counter) && signCount <= passkey.counter) {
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

  if (flags & BS && !(flags & BE)) throw new PasskeyError("backed up but not backup eligible");

  return { flags, signCount: new DataView(authData.buffer, authData.byteOffset).getUint32(33) };
}

async function importCoseKey(cose: Uint8Array<ArrayBuffer>): Promise<{ key: CryptoKey; algorithm: number }> {
  const { value: k } = cbor(cose, 0);

  if (!(k instanceof Map)) throw new PasskeyError("invalid public key");

  const [kty, alg, a, b, c] = [1, 3, -1, -2, -3].map((label) => k.get(label));
  let jwk: JsonWebKey;

  if (alg === ES256 && kty === 2 && a === 1 && b instanceof Uint8Array && c instanceof Uint8Array) {
    jwk = { kty: "EC", crv: "P-256", x: base64UrlEncode(b), y: base64UrlEncode(c) };
  } else if (alg === RS256 && kty === 3 && a instanceof Uint8Array && a.length >= 256 && b instanceof Uint8Array) {
    jwk = { kty: "RSA", n: base64UrlEncode(a), e: base64UrlEncode(b) };
  } else if (alg === EDDSA && kty === 1 && a === 6 && b instanceof Uint8Array) {
    jwk = { kty: "OKP", crv: "Ed25519", x: base64UrlEncode(b) };
  } else {
    throw new PasskeyError(`unsupported public key (alg ${String(alg)})`);
  }

  try {
    return { key: await crypto.subtle.importKey("jwk", jwk, KEY_PARAMS[alg]!, false, ["verify"]), algorithm: alg };
  } catch {
    throw new PasskeyError("invalid public key");
  }
}

/**
 * Verifies a packed attestation statement (WebAuthn §8.2) and returns its certificates as base64url,
 * empty for self attestation. Trust in the certificates (chain, root, revocation) is left to the app.
 */
async function verifyPacked(
  attStmt: Map<CborValue, CborValue>,
  authData: Uint8Array<ArrayBuffer>,
  clientData: Uint8Array<ArrayBuffer>,
  credentialKey: CryptoKey,
  credentialAlgorithm: number,
): Promise<string[]> {
  const alg = attStmt.get("alg");
  const sig = attStmt.get("sig");
  const x5c = attStmt.get("x5c");

  if (typeof alg !== "number" || !(sig instanceof Uint8Array)) {
    throw new PasskeyError("invalid packed attestation statement");
  }

  const data = new Uint8Array([...authData, ...(await sha256(clientData))]);
  let key = credentialKey;
  let certs: Uint8Array<ArrayBuffer>[] = [];

  if (x5c === undefined) {
    // Self attestation: signed by the credential key itself.
    if (alg !== credentialAlgorithm) throw new PasskeyError("attestation alg does not match the credential public key");
  } else {
    if (!Array.isArray(x5c) || x5c.length === 0 || !x5c.every((cert) => cert instanceof Uint8Array)) {
      throw new PasskeyError("invalid packed attestation x5c");
    }

    certs = x5c as Uint8Array<ArrayBuffer>[];
    const spki = attestationCertificateKey(certs[0]!, authData.subarray(37, 53));

    try {
      key = await crypto.subtle.importKey("spki", spki, KEY_PARAMS[alg]!, false, ["verify"]);
    } catch {
      throw new PasskeyError(`attestation certificate key does not match alg ${alg}`);
    }
  }

  if (!(await verifySignature(key, alg, sig, data))) throw new PasskeyError("invalid attestation signature");

  return certs.map((cert) => base64UrlEncode(cert));
}

/**
 * Checks what WebAuthn §8.2.1 asks of a packed attestation certificate without a trust store (X.509 v3,
 * basic constraints CA false, an id-fido-gen-ce-aaguid that matches authData) and returns its SubjectPublicKeyInfo.
 */
function attestationCertificateKey(cert: Uint8Array<ArrayBuffer>, aaguid: Uint8Array): Uint8Array<ArrayBuffer> {
  try {
    // Certificate: SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    const [tbs] = derItems(derItems(cert)[0]!.body);
    // version, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, then the optional fields.
    const [version, , , , , , spki, ...optional] = derItems(tbs!.body);

    // [0] EXPLICIT INTEGER 2 means v3.
    if (version?.tag !== 0xa0 || hex(version.body) !== "020102") {
      throw new PasskeyError("attestation certificate is not X.509 version 3");
    }

    // [3] EXPLICIT SEQUENCE OF Extension: SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
    const [extensions] = derItems(optional.find((item) => item.tag === 0xa3)?.body ?? new Uint8Array());
    let hasBasicConstraints = false;

    for (const extension of derItems(extensions?.body ?? new Uint8Array())) {
      const [id, ...fields] = derItems(extension.body);
      const oid = hex(id!.body);

      if (oid !== BASIC_CONSTRAINTS && oid !== AAGUID_EXTENSION) continue;

      const critical = fields.length === 2 && fields[0]!.body[0] !== 0;
      // extnValue wraps the DER of the extension's value.
      const [value] = derItems(fields.at(-1)!.body);

      if (oid === BASIC_CONSTRAINTS) {
        // BasicConstraints: SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
        const [ca] = derItems(value!.body);

        if (ca?.tag === 0x01 && ca.body[0] !== 0) throw new PasskeyError("attestation certificate is a CA");

        hasBasicConstraints = true;
      } else if (critical || value!.tag !== 0x04 || hex(value!.body) !== hex(aaguid)) {
        throw new PasskeyError("attestation certificate AAGUID does not match authData");
      }
    }

    if (!hasBasicConstraints) throw new PasskeyError("attestation certificate has no basic constraints");

    return spki!.raw;
  } catch (error) {
    throw error instanceof PasskeyError ? error : new PasskeyError("invalid attestation certificate");
  }
}

/** Splits DER into its top-level elements: tag, contents, and the whole element. Throws on truncated input. */
function derItems(
  bytes: Uint8Array<ArrayBuffer>,
): { tag: number; body: Uint8Array<ArrayBuffer>; raw: Uint8Array<ArrayBuffer> }[] {
  const items = [];
  let pos = 0;

  while (pos < bytes.length) {
    const start = pos;
    // A missing length byte reads as 0x80 (indefinite), which is rejected.
    let length = bytes[pos + 1] ?? 0x80;

    pos += 2;

    // Long form: 0x81 to 0x83 say how many length bytes follow, plenty for a certificate.
    if (length > 0x80 && length < 0x84) {
      const size = length - 0x80;

      length = 0;

      for (const byte of bytes.subarray(pos, (pos += size))) length = length * 256 + byte;
    } else if (length >= 0x80) {
      throw new Error("unsupported DER length");
    }

    if (pos + length > bytes.length) throw new Error("truncated DER");

    items.push({ tag: bytes[start]!, body: bytes.subarray(pos, (pos += length)), raw: bytes.subarray(start, pos) });
  }

  return items;
}

/** ECDSA signatures are DER-encoded; Web Crypto wants raw r||s. */
async function verifySignature(
  key: CryptoKey,
  algorithm: number,
  signature: Uint8Array<ArrayBuffer>,
  data: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  return algorithm === ES256
    ? crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(signature), data)
    : crypto.subtle.verify(key.algorithm, key, signature, data);
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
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

function descriptors(
  list: Pick<Passkey, "credentialID" | "transports">[] = [],
): CreationOptionsJSON["excludeCredentials"] {
  return list.map(({ credentialID, transports }) => ({
    type: "public-key" as const,
    id: credentialID,
    transports: (transports ?? "").split(",").filter(Boolean),
  }));
}

function cbor(bytes: Uint8Array<ArrayBuffer>, start: number): { value: CborValue; end: number } {
  try {
    return decodeCbor(bytes, start);
  } catch (error) {
    throw new PasskeyError(error instanceof Error ? error.message : "invalid CBOR");
  }
}

function decode(value: unknown, name: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string") throw new PasskeyError(`invalid ${name}`);

  try {
    return base64UrlDecode(value);
  } catch {
    throw new PasskeyError(`invalid ${name}`);
  }
}
