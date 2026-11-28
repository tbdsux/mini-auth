const VERSION = "v1";
const encoder = new TextEncoder();

export interface SealOptions {
  /** The first secret encrypts; all are tried when unsealing. Each needs at least 32 characters. */
  secrets: string[];
  /** Seconds until the token expires. */
  maxAge: number;
}

export interface UnsealOptions {
  /** Every secret that may have sealed the token, newest first. */
  secrets: string[];
}

/** Encrypts `data` (anything JSON can hold) into a compact token: `v1.<key id>.<iv + ciphertext>`. */
export async function seal(data: unknown, { secrets, maxAge }: SealOptions): Promise<string> {
  checkSecrets(secrets);

  if (!(maxAge > 0 && Number.isFinite(maxAge))) throw new Error("maxAge must be a positive number of seconds");

  const { kid, key } = await deriveKey(secrets[0]!);
  const header = `${VERSION}.${kid}`;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify({ d: data, e: Date.now() + maxAge * 1000 }));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(header) },
    key,
    plaintext,
  );
  const body = new Uint8Array(iv.length + ciphertext.byteLength);

  body.set(iv);
  body.set(new Uint8Array(ciphertext), iv.length);

  return `${header}.${base64Url(body)}`;
}

/** Decrypts a token from `seal`. Returns null when it is missing, malformed, tampered with, expired or sealed by an unknown secret. */
export async function unseal<T = unknown>(
  token: string | null | undefined,
  { secrets }: UnsealOptions,
): Promise<T | null> {
  checkSecrets(secrets);

  const [version, kid, body, ...rest] = token?.split(".") ?? [];

  if (version !== VERSION || !kid || !body || rest.length) return null;

  try {
    for (const secret of secrets) {
      const derived = await deriveKey(secret);

      if (derived.kid !== kid) continue;

      const bytes = fromBase64Url(body);
      const additionalData = encoder.encode(`${version}.${kid}`);
      const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: bytes.subarray(0, 12), additionalData },
        derived.key,
        bytes.subarray(12),
      );
      const { d, e } = JSON.parse(new TextDecoder().decode(plaintext));

      // `seal(undefined)` stores no `d`: return null, as the type promises.
      return typeof e === "number" && Date.now() < e ? (d ?? null) : null;
    }
  } catch {
    // Bad base64, a failed auth tag or bad JSON: treat as tampered.
  }

  return null;
}

export function checkSecrets(secrets: string[]): void {
  if (!secrets.length || secrets.some((secret) => typeof secret !== "string" || secret.length < 32)) {
    throw new Error("secrets must be a non-empty array of strings with at least 32 characters each");
  }
}

/** HKDF-SHA256 gives a 32-byte AES key plus a 6-byte key id, so the id reveals nothing usable about the key. */
async function deriveKey(secret: string): Promise<{ kid: string; key: CryptoKey }> {
  const ikm = await crypto.subtle.importKey("raw", encoder.encode(secret), "HKDF", false, ["deriveBits"]);
  // Still "mini-session", the package's old name: changing it would change every key and end every session.
  const params = { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: encoder.encode("mini-session v1") };
  const bits = new Uint8Array(await crypto.subtle.deriveBits(params, ikm, 38 * 8));
  const key = await crypto.subtle.importKey("raw", bits.subarray(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);

  return { kid: base64Url(bits.subarray(32)), key };
}

function base64Url(bytes: Uint8Array): string {
  // Not `fromCharCode(...bytes)`: spreading a large payload overflows the call stack.
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}
