export interface CookieOptions {
  /** Seconds until the cookie expires; 0 deletes it. Omit for a cookie that ends with the browser session. */
  maxAge?: number;
  domain?: string;
  /** Default "/". */
  path?: string;
  /** Default true: scripts cannot read the cookie. */
  httpOnly?: boolean;
  /** Default true: sent over https only (browsers treat localhost as secure). */
  secure?: boolean;
  /** Default "Lax". "None" needs `secure`. */
  sameSite?: "Strict" | "Lax" | "None";
}

// RFC 6265 cookie-name token, and attribute values without ";" or control characters.
const NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const ATTRIBUTE = /^[\x20-\x3a\x3c-\x7e]+$/;

// The size RFC 6265 §6.1 has browsers accept: name, value and attributes. They silently drop larger cookies.
const MAX_BYTES = 4096;

/** Builds a `Set-Cookie` header value. The value is URI-encoded; `parseCookies` decodes it. Throws over 4096 bytes. */
export function serializeCookie(name: string, value: string, options: CookieOptions = {}): string {
  const { maxAge, domain, path = "/", httpOnly = true, secure = true, sameSite = "Lax" } = options;

  if (!NAME.test(name)) throw new Error(`Invalid cookie name: ${name}`);

  if (maxAge !== undefined && !Number.isInteger(maxAge)) throw new Error("maxAge must be an integer number of seconds");

  if (!["Strict", "Lax", "None"].includes(sameSite)) throw new Error(`Invalid SameSite: ${sameSite}`);

  // Browsers drop a SameSite=None cookie that is not Secure.
  if (sameSite === "None" && !secure) throw new Error("SameSite=None needs secure");

  // Browsers also drop these, and read the prefix in any letter case (RFC 6265bis §4.1.3).
  if (/^__(secure|host)-/i.test(name) && !secure) throw new Error(`Cookie ${name} needs secure`);

  if (/^__host-/i.test(name) && (domain !== undefined || path !== "/"))
    throw new Error(`Cookie ${name} needs path "/" and no domain`);

  for (const attribute of [domain, path]) {
    if (attribute !== undefined && !ATTRIBUTE.test(attribute))
      throw new Error(`Invalid cookie attribute: ${attribute}`);
  }

  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`];

  if (maxAge !== undefined) parts.push(`Max-Age=${maxAge}`);

  if (domain !== undefined) parts.push(`Domain=${domain}`);

  if (httpOnly) parts.push("HttpOnly");

  if (secure) parts.push("Secure");

  parts.push(`SameSite=${sameSite}`);

  const header = parts.join("; ");

  // Every part is ASCII, so the length is in bytes.
  if (header.length > MAX_BYTES)
    throw new Error(`Cookie ${name} is ${header.length} bytes; browsers drop cookies over ${MAX_BYTES}`);

  return header;
}

/** Parses a `Cookie` request header. When a name repeats, the first wins (browsers send the most specific path first). */
export function parseCookies(header: string | null | undefined): Record<string, string> {
  const cookies: Record<string, string> = Object.create(null);

  for (const part of header?.split(";") ?? []) {
    const eq = part.indexOf("=");
    const name = part.slice(0, eq).trim();

    if (eq === -1 || !name || name in cookies) continue;

    cookies[name] = decode(part.slice(eq + 1).trim());
  }

  return cookies;
}

function decode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
