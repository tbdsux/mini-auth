import { base64UrlEncode, randomToken, sha256 } from "@tbdhdev/auth-core";
import { type CookieOptions, parseCookies, serializeCookie } from "./cookie.ts";
import { type CookieSource, cookieHeader } from "./create-session.ts";

type Awaitable<T> = T | Promise<T>;

export interface DatabaseSessionOptions {
  /** Seconds until a session expires; also the cookie's `Max-Age`. */
  maxAge: number;
  /** Default "session". */
  cookieName?: string;
  /** Cookie attributes; the defaults are `HttpOnly`, `Secure`, `SameSite=Lax` and `Path=/`. */
  cookie?: Omit<CookieOptions, "maxAge">;
}

/** A row of Better Auth's `session` table. `token` is the SHA-256 of the cookie's token, never the token itself. */
export interface SessionRow {
  id: string;
  token: string;
  userId: string;
  expiresAt: Date;
  ipAddress: string | null;
  userAgent: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface DatabaseSession {
  /** A new `session` row for `userId` to insert, and the `Set-Cookie` header value that carries its token. */
  create(
    userId: string,
    details?: { ipAddress?: string; userAgent?: string },
  ): Promise<{ session: SessionRow; cookie: string }>;
  /**
   * The request's session: `find` looks a row up by its `token` column. Null when the cookie is missing or
   * malformed (without calling `find`), the row is unknown, or it has expired. The row's `expiresAt` may be a `Date`,
   * an ISO string or milliseconds since the epoch, so a row from a JSON store works as it is.
   */
  get<Row extends { expiresAt: Date | string | number }>(
    source: CookieSource,
    find: (token: string) => Awaitable<Row | null | undefined>,
  ): Promise<Row | null>;
  /** A `Set-Cookie` header value that deletes the session cookie. Delete the row as well. */
  destroy(): string;
}

// randomToken(): 32 bytes, unpadded base64url.
const TOKEN = /^[\w-]{43}$/;

/** Sessions kept in Better Auth's `session` table, revocable one by one; the cookie holds only a random token. */
export function createDatabaseSession(options: DatabaseSessionOptions): DatabaseSession {
  const { maxAge, cookieName = "session", cookie } = options;
  // Built up front so bad options throw at startup, not mid-request.
  const expired = serializeCookie(cookieName, "", { ...cookie, maxAge: 0 });

  if (!(Number.isInteger(maxAge) && maxAge > 0)) throw new Error("maxAge must be a positive integer number of seconds");

  return {
    async create(userId, { ipAddress, userAgent } = {}) {
      const token = randomToken();
      const now = new Date();

      return {
        session: {
          id: crypto.randomUUID(),
          token: await hashOf(token),
          userId,
          expiresAt: new Date(now.getTime() + maxAge * 1000),
          ipAddress: ipAddress ?? null,
          userAgent: userAgent ?? null,
          createdAt: now,
          updatedAt: now,
        },
        cookie: serializeCookie(cookieName, token, { ...cookie, maxAge }),
      };
    },
    async get(source, find) {
      const token = parseCookies(cookieHeader(source))[cookieName];

      if (!token || !TOKEN.test(token)) return null;

      const row = await find(await hashOf(token));

      // Written as "not before" so an invalid Date (NaN) counts as expired.
      return row && Date.now() < new Date(row.expiresAt).getTime() ? row : null;
    },
    destroy: () => expired,
  };
}

async function hashOf(token: string): Promise<string> {
  return base64UrlEncode(await sha256(token));
}
