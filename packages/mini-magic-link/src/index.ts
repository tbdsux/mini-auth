export interface Token {
  /** Send this to the user (in a link); never store it. */
  token: string;
  /** SHA-256 of the token, base64url. Store this. */
  tokenHash: string;
  expiresAt: Date;
}

export interface Code {
  /** Send this to the user (in an email); never store it. */
  code: string;
  /** SHA-256 of the code, base64url. Store this. */
  codeHash: string;
  expiresAt: Date;
}

export interface VerifyOptions {
  expiresAt: Date;
  /** Defaults to the current time. */
  now?: Date;
}

/** Creates a random login token (32 bytes, base64url) that expires after `ttl` seconds. */
export async function createToken({ ttl }: { ttl: number }): Promise<Token> {
  const expiresAt = expiry(ttl);
  const token = base64Url(crypto.getRandomValues(new Uint8Array(32)));

  return { token, tokenHash: await sha256(token), expiresAt };
}

/** Creates a random numeric code (6 digits by default) that expires after `ttl` seconds. */
export async function createCode({ ttl, digits = 6 }: { ttl: number; digits?: number }): Promise<Code> {
  const expiresAt = expiry(ttl);

  if (!Number.isInteger(digits) || digits < 4 || digits > 12) throw new Error("digits must be an integer from 4 to 12");

  let code = "";

  while (code.length < digits) {
    for (const byte of crypto.getRandomValues(new Uint8Array(digits))) {
      // 250 is the largest multiple of 10 under 256; dropping bytes 250-255 keeps every digit equally likely.
      if (byte < 250 && code.length < digits) code += byte % 10;
    }
  }

  return { code, codeHash: await sha256(code), expiresAt };
}

/** True when `token` matches the stored hash and has not expired. Delete the stored record on success. */
export function verifyToken(token: string, options: VerifyOptions & { tokenHash: string }): Promise<boolean> {
  return verify(token, options.tokenHash, options);
}

/** True when `code` matches the stored hash and has not expired. Delete the stored record on success. */
export function verifyCode(code: string, options: VerifyOptions & { codeHash: string }): Promise<boolean> {
  return verify(code, options.codeHash, options);
}

/** Adds `token` (and any extra `params`) to the query of `baseUrl`. */
export function buildLink(baseUrl: string | URL, token: string, params?: Record<string, string>): string {
  const url = new URL(baseUrl);

  for (const [key, value] of Object.entries(params ?? {})) url.searchParams.set(key, value);

  url.searchParams.set("token", token);

  return url.toString();
}

async function verify(value: string, hash: string, { expiresAt, now = new Date() }: VerifyOptions): Promise<boolean> {
  const candidate = await sha256(value);

  // Written as "not before" so an invalid Date (NaN) counts as expired.
  if (!(now.getTime() < expiresAt.getTime())) return false;

  if (candidate.length !== hash.length) return false;

  let diff = 0;

  for (let i = 0; i < hash.length; i++) diff |= candidate.charCodeAt(i) ^ hash.charCodeAt(i);

  return diff === 0;
}

function expiry(ttl: number): Date {
  if (!(ttl > 0) || !Number.isFinite(ttl)) throw new Error("ttl must be a positive number of seconds");

  return new Date(Date.now() + ttl * 1000);
}

async function sha256(value: string): Promise<string> {
  return base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
}

function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}
