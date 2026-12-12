import { base64UrlEncode, sha256 } from "@tbdhdev/auth-core";

export interface ApiKey {
  /** Show this to the user once; never store it. */
  key: string;
  /** A row for Better Auth's `apikey` table. Add `referenceId` (the owner), `name` and `expiresAt`, then insert it. */
  apikey: ApiKeyRow;
}

/** The `apikey` columns this library can fill; the rest are yours or have database defaults. */
export interface ApiKeyRow {
  id: string;
  /** SHA-256 of the key, unpadded base64url: look keys up by it. */
  key: string;
  prefix: string;
  /** The prefix and the first 4 random characters, e.g. `sk_live_4fNq`: safe to store and show in a list of keys. */
  start: string;
  createdAt: Date;
  updatedAt: Date;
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
  const now = new Date();

  return {
    key,
    apikey: {
      id: crypto.randomUUID(),
      key: await hashApiKey(key),
      prefix,
      start: key.slice(0, prefix.length + 5),
      createdAt: now,
      updatedAt: now,
    },
  };
}

/** SHA-256 of `key`, unpadded base64url (as Better Auth's default key hasher): the `key` column to look it up by. */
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
