import { base64UrlEncode, sha256 } from "@tbdhdev/auth-core";

export interface ApiKey {
  /** Show this to the user once; never store it. */
  key: string;
  /** SHA-256 of the key, base64url. Store this and look keys up by it. */
  hash: string;
  /** The prefix and the key's last 4 characters, e.g. `sk_live_…a1B2`: safe to store and show in a list of keys. */
  hint: string;
}

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
// 43 base62 characters carry 256 bits; CRC32 fits in 6 (62^6 > 2^32).
const SECRET_LENGTH = 43;
const CHECKSUM_LENGTH = 6;
const PREFIX = /^[a-z](?:[a-z0-9_]*[a-z0-9])?$/i;
// The secret and checksum are a fixed-length tail, so a prefix may itself contain "_".
const KEY = /^([a-z](?:[a-z0-9_]*[a-z0-9])?)_[0-9a-z]{49}$/i;

/**
 * Creates a key `<prefix>_<43 random base62 characters><6-character CRC32 checksum>`.
 * `prefix` starts with a letter and holds letters, digits and `_`, but doesn't end with `_` (e.g. `sk_live`).
 */
export async function generateApiKey({ prefix }: { prefix: string }): Promise<ApiKey> {
  if (!PREFIX.test(prefix)) {
    throw new Error("prefix must start with a letter, hold only letters, digits and _, and not end with _");
  }

  const body = `${prefix}_${randomBase62(SECRET_LENGTH)}`;
  const key = body + checksum(body);

  return { key, hash: await hashApiKey(key), hint: `${prefix}_…${key.slice(-4)}` };
}

/** SHA-256 of `key`, base64url: the value to store and look the key up by. */
export async function hashApiKey(key: string): Promise<string> {
  return base64UrlEncode(await sha256(key));
}

/**
 * True when `key` has the format and a valid checksum, and the given `prefix` if any. Checks no database: a key
 * that passes may still be unknown or revoked.
 */
export function isApiKey(key: string, options: { prefix?: string } = {}): boolean {
  const match = KEY.exec(key);

  if (!match || (options.prefix !== undefined && match[1] !== options.prefix)) return false;

  return checksum(key.slice(0, -CHECKSUM_LENGTH)) === key.slice(-CHECKSUM_LENGTH);
}

function randomBase62(length: number): string {
  let out = "";

  while (out.length < length) {
    for (const byte of crypto.getRandomValues(new Uint8Array(length))) {
      // 248 is the largest multiple of 62 under 256; dropping bytes 248-255 keeps every character equally likely.
      if (byte < 248 && out.length < length) out += BASE62.charAt(byte % 62);
    }
  }

  return out;
}

/** CRC32 (IEEE) of an ASCII string, as 6 base62 characters. */
function checksum(text: string): string {
  let crc = ~0;

  for (let i = 0; i < text.length; i++) {
    crc ^= text.charCodeAt(i);

    for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }

  let value = ~crc >>> 0;
  let out = "";

  for (let i = 0; i < CHECKSUM_LENGTH; i++, value = Math.floor(value / 62)) out = BASE62.charAt(value % 62) + out;

  return out;
}
