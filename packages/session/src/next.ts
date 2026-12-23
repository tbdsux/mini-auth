import { serializeCookie } from "./cookie.ts";
import { checkSessionOptions, type SessionOptions } from "./create-session.ts";
import { seal, unseal } from "./session.ts";

/** The part of Next.js's `cookies()` store this adapter uses, typed structurally so `next` is not a dependency. */
export interface NextCookieStore {
  get(name: string): { value: string } | undefined;
  set(
    name: string,
    value: string,
    options: {
      maxAge: number;
      path: string;
      domain?: string;
      httpOnly: boolean;
      secure: boolean;
      sameSite: "strict" | "lax" | "none";
    },
  ): unknown;
}

export interface NextSessionOptions extends SessionOptions {
  /** `cookies` from `next/headers`. */
  cookies: () => NextCookieStore | Promise<NextCookieStore>;
}

export interface NextSession<T> {
  /** The session data, or null when the cookie is missing, tampered with, expired or sealed by an unknown secret. */
  get(): Promise<T | null>;
  /** Seals `data` into the session cookie; throws when it is over 4096 bytes. Server actions and route handlers only: Next.js forbids setting cookies while rendering. */
  commit(data: T): Promise<void>;
  /** Deletes the session cookie. Server actions and route handlers only. */
  destroy(): Promise<void>;
}

/** A session on the Next.js App Router `cookies()` store, for server components, server actions and route handlers. */
export function nextSession<T = unknown>(options: NextSessionOptions): NextSession<T> {
  const { secrets, maxAge, cookieName = "session", cookie = {}, cookies } = options;
  const { domain, path = "/", httpOnly = true, secure = true, sameSite = "Lax" } = cookie;

  // Next.js does not validate cookie names or attributes, so check them here, at startup.
  serializeCookie(cookieName, "", cookie);
  checkSessionOptions(options);

  const attributes = { domain, path, httpOnly, secure, sameSite: sameSite.toLowerCase() as "strict" | "lax" | "none" };

  return {
    get: async () => unseal<T>((await cookies()).get(cookieName)?.value, { secrets, purpose: cookieName }),
    commit: async (data) => {
      const token = await seal(data, { secrets, maxAge, purpose: cookieName });

      // For its size check, which Next.js doesn't do either.
      serializeCookie(cookieName, token, { ...cookie, maxAge });

      (await cookies()).set(cookieName, token, { ...attributes, maxAge });
    },
    destroy: async () => {
      (await cookies()).set(cookieName, "", { ...attributes, maxAge: 0 });
    },
  };
}
