// Internal and unpublished: packages import this file by relative path, so their builds inline it.
// Never export these from a package's public API.

const encoder = new TextEncoder();

/** Unpadded base64url (RFC 4648 §5). */
export function base64UrlEncode(bytes: Uint8Array): string {
  // Not `fromCharCode(...bytes)`: spreading a large input overflows the call stack.
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** Decodes unpadded base64url. Throws a TypeError on anything else. */
export function base64UrlDecode(value: string): Uint8Array<ArrayBuffer> {
  // atob also takes "+", "/", "=" and whitespace, which would let one value be written several ways.
  if (!/^[\w-]*$/.test(value)) throw new TypeError("invalid base64url");

  let bytes: Uint8Array<ArrayBuffer>;

  try {
    bytes = Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  } catch {
    throw new TypeError("invalid base64url");
  }

  // atob ignores unused trailing bits ("QR" decodes like "QQ"), which is one more way to write a value.
  if (base64UrlEncode(bytes) !== value) throw new TypeError("invalid base64url");

  return bytes;
}

/** SHA-256 of `data` (a string is UTF-8 encoded). */
export async function sha256(data: string | Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? encoder.encode(data) : data));
}

/** 32 random bytes, base64url: for tokens, codes, states and challenges. */
export function randomToken(): string {
  return base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
}

/** Compares in time that depends only on the length, so it doesn't reveal how much of a secret matched. */
export function timingSafeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  if (a.length !== b.length) return false;

  let diff = 0;

  for (let i = 0; i < a.length; i++) diff |= at(a, i) ^ at(b, i);

  return diff === 0;
}

/** A plain JSON object: not null, not an array. */
export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function at(value: string | Uint8Array, i: number): number {
  return typeof value === "string" ? value.charCodeAt(i) : value[i]!;
}
