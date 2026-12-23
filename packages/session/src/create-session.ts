import { type CookieOptions, parseCookies, serializeCookie } from "./cookie.ts";
import { checkSecrets, seal, unseal } from "./session.ts";

export interface SessionOptions {
  /** Newest first: the first secret seals, every secret is tried when unsealing. Each needs at least 32 characters. */
  secrets: string[];
  /** Seconds until the session expires; also the cookie's `Max-Age`. */
  maxAge: number;
  /** Default "session". */
  cookieName?: string;
  /** Cookie attributes; the defaults are `HttpOnly`, `Secure`, `SameSite=Lax` and `Path=/`. */
  cookie?: Omit<CookieOptions, "maxAge">;
}

interface HeadersLike {
  get(name: string): string | null;
}

/**
 * Where to read the `Cookie` header from: a `Request` (or anything with web `Headers`), `Headers`,
 * a Node / Express / Fastify request, or the header value itself.
 */
export type CookieSource =
  | HeadersLike
  | { headers: HeadersLike | { cookie?: string | undefined } }
  | string
  | null
  | undefined;

export interface Session<T> {
  /** The session data, or null when the cookie is missing, tampered with, expired or sealed by an unknown secret. */
  get(source: CookieSource): Promise<T | null>;
  /** Seals `data` into a `Set-Cookie` header value. Throws when it is over 4096 bytes, which browsers drop. */
  commit(data: T): Promise<string>;
  /** A `Set-Cookie` header value that deletes the session cookie. */
  destroy(): string;
}

/** Reads and writes a sealed session cookie on web-standard requests and responses. */
export function createSession<T = unknown>(options: SessionOptions): Session<T> {
  const { secrets, maxAge, cookieName = "session", cookie } = options;
  // Built up front so bad options throw at startup, not mid-request.
  const expired = serializeCookie(cookieName, "", { ...cookie, maxAge: 0 });

  checkSessionOptions(options);

  return {
    // The cookie name is the purpose, so another session's cookie, sealed with the same secrets, can't be passed off as this one.
    get: (source) => unseal<T>(parseCookies(cookieHeader(source))[cookieName], { secrets, purpose: cookieName }),
    commit: async (data) =>
      serializeCookie(cookieName, await seal(data, { secrets, maxAge, purpose: cookieName }), { ...cookie, maxAge }),
    destroy: () => expired,
  };
}

/** Throws unless `secrets` are valid and `maxAge` fits both the sealed token and the cookie's `Max-Age`. */
export function checkSessionOptions({ secrets, maxAge }: SessionOptions): void {
  checkSecrets(secrets);

  if (!(Number.isInteger(maxAge) && maxAge > 0)) throw new Error("maxAge must be a positive integer number of seconds");
}

export function cookieHeader(source: CookieSource): string | null | undefined {
  if (!source || typeof source === "string") return source;

  const headers = "headers" in source ? source.headers : source;

  // Check the type: Node's `req.headers` is a plain object, and a client can send a header named "get".
  if ("get" in headers && typeof headers.get === "function") return headers.get("cookie");

  return (headers as { cookie?: string }).cookie;
}
