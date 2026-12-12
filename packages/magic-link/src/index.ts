import { base64UrlEncode, randomToken, sha256, timingSafeEqual } from "@tbdhdev/auth-core";

/** A row of Better Auth's `verification` table. */
export interface Verification {
  id: string;
  identifier: string;
  value: string;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

export interface Token {
  /** Send this to the user (in a link); never store it. */
  token: string;
  /** Insert this. `identifier` is `magic-link:` and the token's SHA-256, base64url; `value` is what you passed. */
  verification: Verification;
}

export interface Code {
  /** Send this to the user (in an email); never store it. */
  code: string;
  /** Insert this. `identifier` is `login-code:` and the key; `value` is the code's SHA-256, base64url. */
  verification: Verification;
}

/**
 * When a row expires, as `verifyToken` and `verifyCode` take it: a `Date`, an ISO string or milliseconds since the
 * epoch, so a row from a JSON store works as it is.
 */
export type ExpiresAt = Date | string | number;

export interface VerifyOptions {
  /** Defaults to the current time. */
  now?: Date;
}

/**
 * Creates a random login token (32 bytes, base64url) and its verification row, which expires after `ttl` seconds.
 * `value` is what the link proves, such as the email.
 */
export async function createToken({ ttl, value }: { ttl: number; value: string }): Promise<Token> {
  const token = randomToken();

  return { token, verification: row(await tokenIdentifier(token), value, ttl) };
}

/** The `identifier` of `token`'s verification row: find or delete the row by it. */
export async function tokenIdentifier(token: string): Promise<string> {
  return `magic-link:${await hashOf(token)}`;
}

/**
 * Creates a random numeric code (6 digits by default) and its verification row, which expires after `ttl` seconds.
 * `key` is who the code is for, such as the email.
 */
export async function createCode({
  ttl,
  key,
  digits = 6,
}: {
  ttl: number;
  key: string;
  digits?: number;
}): Promise<Code> {
  if (!Number.isInteger(digits) || digits < 4 || digits > 12) throw new Error("digits must be an integer from 4 to 12");

  let code = "";

  while (code.length < digits) {
    for (const byte of crypto.getRandomValues(new Uint8Array(digits))) {
      // 250 is the largest multiple of 10 under 256; dropping bytes 250-255 keeps every digit equally likely.
      if (byte < 250 && code.length < digits) code += byte % 10;
    }
  }

  return { code, verification: row(`login-code:${key}`, await hashOf(code), ttl) };
}

/** The `identifier` and `value` of the row `createCode` made for `key` and `code`: delete the row where both match. */
export async function codeLookup(key: string, code: string): Promise<{ identifier: string; value: string }> {
  return { identifier: `login-code:${key}`, value: await hashOf(code) };
}

/** True when `token` matches the row's `identifier` and the row has not expired. Delete the row on use. */
export async function verifyToken(
  token: string,
  verification: Pick<Verification, "identifier"> & { expiresAt: ExpiresAt },
  options?: VerifyOptions,
): Promise<boolean> {
  return verify(await tokenIdentifier(token), verification.identifier, verification.expiresAt, options);
}

/** True when `code` matches the row's `value` and the row has not expired. Delete the row on use. */
export async function verifyCode(
  code: string,
  verification: Pick<Verification, "value"> & { expiresAt: ExpiresAt },
  options?: VerifyOptions,
): Promise<boolean> {
  return verify(await hashOf(code), verification.value, verification.expiresAt, options);
}

/** Adds `token` (and any extra `params`) to the query of `baseUrl`. */
export function buildLink(baseUrl: string | URL, token: string, params?: Record<string, string>): string {
  const url = new URL(baseUrl);

  for (const [key, value] of Object.entries(params ?? {})) url.searchParams.set(key, value);

  url.searchParams.set("token", token);

  return url.toString();
}

function verify(
  candidate: string,
  stored: string,
  expiresAt: ExpiresAt,
  { now = new Date() }: VerifyOptions = {},
): boolean {
  // Written as "not before" so an invalid Date (NaN) counts as expired.
  if (!(now.getTime() < new Date(expiresAt).getTime())) return false;

  return timingSafeEqual(candidate, stored);
}

function row(identifier: string, value: string, ttl: number): Verification {
  if (!(ttl > 0) || !Number.isFinite(ttl)) throw new Error("ttl must be a positive number of seconds");

  const now = Date.now();

  return {
    id: crypto.randomUUID(),
    identifier,
    value,
    expiresAt: new Date(now + ttl * 1000),
    createdAt: new Date(now),
    updatedAt: new Date(now),
  };
}

async function hashOf(secret: string): Promise<string> {
  return base64UrlEncode(await sha256(secret));
}
