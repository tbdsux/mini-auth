import { timingSafeEqual } from "@tbdhdev/auth-core";
import { hash, verify } from "../../password/src/index.ts";

export type Algorithm = "SHA-1" | "SHA-256" | "SHA-512";

export interface HotpOptions {
  /** HMAC hash. Default "SHA-1", the only one most authenticator apps support. */
  algorithm?: Algorithm;
  /** Code length. Default 6. */
  digits?: number;
}

export interface TotpOptions extends HotpOptions {
  /** Seconds per time step. Default 30. */
  period?: number;
  /** Current time in milliseconds. Default `Date.now()`. */
  time?: number;
}

export interface VerifyTotpOptions extends TotpOptions {
  /** Accept codes this many steps before or after the current one. Default 1. */
  window?: number;
}

export interface OtpauthUriOptions {
  /** Base32 secret, as returned by `generateSecret()`. */
  secret: string;
  /** Service name shown in the authenticator app, e.g. "Acme". */
  issuer: string;
  /** Account name shown in the authenticator app, e.g. an email. */
  account: string;
  algorithm?: Algorithm;
  digits?: number;
  period?: number;
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// Crockford-style: no i, l, o or u, so codes are easy to read and type.
const RECOVERY = "0123456789abcdefghjkmnpqrstvwxyz";

/** RFC 4648 base32, without padding. */
export function base32Encode(bytes: Uint8Array): string {
  let out = "";
  let value = 0;
  let bits = 0;

  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;

    while (bits >= 5) {
      bits -= 5;
      out += BASE32.charAt((value >>> bits) & 31);
    }
  }

  if (bits > 0) out += BASE32.charAt((value << (5 - bits)) & 31);

  return out;
}

/** RFC 4648 base32. Case-insensitive; trailing `=` padding is ignored. Throws on any other character. */
export function base32Decode(input: string): Uint8Array<ArrayBuffer> {
  const chars = input.toUpperCase().replace(/=+$/, "");
  const out = new Uint8Array(Math.floor((chars.length * 5) / 8));
  let value = 0;
  let bits = 0;
  let i = 0;

  for (const char of chars) {
    const index = BASE32.indexOf(char);

    if (index === -1) throw new Error(`invalid base32 character: ${char}`);

    value = ((value << 5) | index) & 0xffff;
    bits += 5;

    if (bits >= 8) {
      bits -= 8;
      out[i++] = (value >>> bits) & 0xff;
    }
  }

  return out;
}

/** A random base32 secret. 20 bytes (160 bits) is what RFC 4226 recommends. */
export function generateSecret(bytes = 20): string {
  if (!Number.isInteger(bytes) || bytes < 1) throw new Error("bytes must be a positive integer");

  return base32Encode(crypto.getRandomValues(new Uint8Array(bytes)));
}

function importKey(secret: string, algorithm: Algorithm): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", base32Decode(secret), { name: "HMAC", hash: algorithm }, false, ["sign"]);
}

async function compute(key: CryptoKey, counter: number, digits: number): Promise<string> {
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error("counter must be a non-negative integer");

  // RFC 4226 §5.3: at least 6 digits; the 31-bit value has at most 10.
  if (!Number.isInteger(digits) || digits < 6 || digits > 10) throw new Error("digits must be an integer from 6 to 10");

  const message = new DataView(new ArrayBuffer(8));

  message.setBigUint64(0, BigInt(counter));

  const mac = new DataView(await crypto.subtle.sign("HMAC", key, message));
  const offset = mac.getUint8(mac.byteLength - 1) & 0xf;
  const binary = mac.getUint32(offset) & 0x7fffffff;

  return String(binary % 10 ** digits).padStart(digits, "0");
}

/** HOTP (RFC 4226) code for `counter`. */
export async function hotp(secret: string, counter: number, options: HotpOptions = {}): Promise<string> {
  const { algorithm = "SHA-1", digits = 6 } = options;

  return compute(await importKey(secret, algorithm), counter, digits);
}

/** TOTP (RFC 6238) code for the current (or given) time. */
export async function totp(secret: string, options: TotpOptions = {}): Promise<string> {
  const { period = 30, time = Date.now(), ...rest } = options;

  checkPeriod(period);

  return hotp(secret, Math.floor(time / 1000 / period), rest);
}

function checkPeriod(period: number): void {
  // A negative or NaN period would make verifyTotp check no steps and quietly return null.
  if (!(Number.isFinite(period) && period > 0)) throw new Error("period must be a positive number of seconds");
}

/**
 * Checks a TOTP code against the current step and `window` steps either side, in constant time.
 * Returns the matched time step, or null. Store it and reject codes whose step is not greater, to stop replays.
 */
export async function verifyTotp(
  code: string,
  secret: string,
  options: VerifyTotpOptions = {},
): Promise<number | null> {
  const { window = 1, period = 30, time = Date.now(), algorithm = "SHA-1", digits = 6 } = options;

  if (!Number.isInteger(window) || window < 0) throw new Error("window must be a non-negative integer");

  checkPeriod(period);

  if (!Number.isFinite(time)) throw new Error("time must be a finite number of milliseconds");

  const key = await importKey(secret, algorithm);
  const current = Math.floor(time / 1000 / period);
  let matched: number | null = null;

  // Check every step without stopping early, so timing does not reveal which one matched. Steps start at 0: from a
  // huge negative step, `step++` would change nothing and spin forever without yielding.
  for (let step = Math.max(0, current - window); step <= current + window; step++) {
    if (timingSafeEqual(await compute(key, step, digits), code) && matched === null) matched = step;
  }

  return matched;
}

/** `otpauth://totp/...` URI for an authenticator app, usually shown as a QR code. */
export function otpauthUri(options: OtpauthUriOptions): string {
  const { secret, issuer, account, algorithm = "SHA-1", digits = 6, period = 30 } = options;
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;

  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: algorithm.replace("-", ""),
    digits: String(digits),
    period: String(period),
  });

  // URLSearchParams writes spaces as "+", which some authenticator apps show literally.
  return `otpauth://totp/${label}?${params.toString().replaceAll("+", "%20")}`;
}

/**
 * Random single-use recovery codes like "7k2mq-x9d4f" (50 bits each).
 * Show them once and store only `hashRecoveryCodes(codes)`: they are as strong as a password.
 */
export function generateRecoveryCodes(count = 10): string[] {
  return Array.from({ length: count }, () => {
    // 256 is a multiple of 32, so masking each byte picks a character without bias.
    const chars = Array.from(crypto.getRandomValues(new Uint8Array(10)), (byte) => RECOVERY.charAt(byte & 31)).join("");

    return `${chars.slice(0, 5)}-${chars.slice(5)}`;
  });
}

/** The `backupCodes` value for Better Auth's `twoFactor` table: a JSON array with a PBKDF2 hash of each code. */
export async function hashRecoveryCodes(codes: string[]): Promise<string> {
  return JSON.stringify(await Promise.all(codes.map((code) => hash(code.trim().toLowerCase()))));
}

/**
 * Checks a recovery code (trimmed, any case) against `backupCodes` from `hashRecoveryCodes`. Returns the new
 * `backupCodes` without the matched code, or null when none matches or `backupCodes` is malformed. Save it only where
 * the stored value is still `backupCodes`, so two uses of one code can't both succeed.
 */
export async function redeemRecoveryCode(code: string, backupCodes: string): Promise<string | null> {
  let hashes: unknown;

  try {
    hashes = JSON.parse(backupCodes);
  } catch {
    return null;
  }

  if (!Array.isArray(hashes) || !hashes.every((stored) => typeof stored === "string")) return null;

  const normalized = code.trim().toLowerCase();
  // Check every hash, so timing does not reveal which code matched.
  const matches = await Promise.all(hashes.map((stored: string) => verify(normalized, stored)));
  const index = matches.indexOf(true);

  if (index === -1) return null;

  return JSON.stringify(hashes.toSpliced(index, 1));
}
