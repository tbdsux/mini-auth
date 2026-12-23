import type { Jwk, JwksSource } from "./jwt.ts";

export interface RemoteJwksOptions {
  fetch?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
}

// An unknown kid refetches at most once a minute, so forged tokens can't flood the JWKS endpoint.
const COOLDOWN_MS = 60_000;

// Keys older than this are refetched before use, so one the issuer revoked doesn't stay trusted.
const MAX_AGE_MS = 10 * 60_000;

// Verification waits for that refetch, so an endpoint that hangs must fail soon.
const TIMEOUT_MS = 5000;

/**
 * A key source for `verify`'s `jwks` option. Caches the JWKS for 10 minutes; a token no cached key verifies refetches
 * it sooner, at most once a minute. A failed refetch keeps the cached keys. Needs https (plain http only on localhost)
 * and refuses redirects.
 */
export function createRemoteJwks(url: string | URL, options: RemoteJwksOptions = {}): JwksSource {
  const { protocol, hostname } = new URL(url);

  if (protocol !== "https:" && !(protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(hostname))) {
    throw new Error(`${String(url)} must use https`);
  }

  const fetchFn = options.fetch ?? ((input, init) => fetch(input, init));
  let keys: Promise<Jwk[]> | undefined;
  let refreshing: Promise<Jwk[]> | undefined;
  // When the last fetch started, and when the last successful one did.
  let fetchedAt = 0;
  let loadedAt = 0;

  const load = async (): Promise<Jwk[]> => {
    // `manual`, not `error`: Cloudflare Workers rejects `redirect: "error"`.
    const res = await fetchFn(url, {
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });

    // Browsers and Deno hide a manual redirect as an opaque response with status 0.
    // Free the connection: an unread body keeps it open in Node and Workers.
    if (!res.ok) await res.body?.cancel();

    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      throw new Error(`${String(url)} redirected; a JWKS endpoint must not redirect`);
    }

    const data: unknown = res.ok ? await res.json().catch(() => undefined) : undefined;

    if (typeof data !== "object" || data === null || !("keys" in data) || !Array.isArray(data.keys)) {
      throw new Error(`No JWKS at ${String(url)}`);
    }

    return data.keys;
  };

  return (refresh) => {
    const now = Date.now();

    if (!keys) {
      fetchedAt = now;
      loadedAt = now;
      keys = load().catch((error: unknown) => {
        keys = undefined;
        throw error;
      });

      return keys;
    }

    const cached = keys;
    const stale = now - loadedAt > MAX_AGE_MS;

    if ((refresh || stale) && now - fetchedAt > COOLDOWN_MS) {
      // Only a success replaces the keys: callers that don't need fresh ones keep them while this is in flight,
      // and a failure (say, an IdP outage) leaves them in place until the cooldown ends.
      fetchedAt = now;
      refreshing = load()
        .then((fresh) => {
          keys = Promise.resolve(fresh);
          loadedAt = now;

          return fresh;
        })
        .finally(() => {
          refreshing = undefined;
        });
    }

    if (refresh && refreshing) return refreshing;

    // Stale keys wait for the refetch too, or a revoked one would be accepted once more.
    return stale && refreshing ? refreshing.catch(() => cached) : cached;
  };
}
