import type { Jwk, JwksSource } from "./jwt.ts";

export interface RemoteJwksOptions {
  fetch?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
}

// An unknown kid refetches at most once a minute, so forged tokens can't flood the JWKS endpoint.
const COOLDOWN_MS = 60_000;

/**
 * A key source for `verify`'s `jwks` option. Fetches the JWKS once and caches it; a token no cached key verifies
 * refetches it, at most once a minute. Needs https (plain http only on localhost) and refuses redirects.
 */
export function createRemoteJwks(url: string | URL, options: RemoteJwksOptions = {}): JwksSource {
  const { protocol, hostname } = new URL(url);

  if (protocol !== "https:" && !(protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(hostname))) {
    throw new Error(`${String(url)} must use https`);
  }

  const fetchFn = options.fetch ?? ((input, init) => fetch(input, init));
  let keys: Promise<Jwk[]> | undefined;
  let refreshing: Promise<Jwk[]> | undefined;
  let fetchedAt = 0;

  const load = async (): Promise<Jwk[]> => {
    // `manual`, not `error`: Cloudflare Workers rejects `redirect: "error"`.
    const res = await fetchFn(url, { headers: { accept: "application/json" }, redirect: "manual" });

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
    if (!keys) {
      fetchedAt = Date.now();
      keys = load().catch((error: unknown) => {
        keys = undefined;
        throw error;
      });
    } else if (refresh && Date.now() - fetchedAt > COOLDOWN_MS) {
      // Only a success replaces the keys: callers that don't need fresh ones keep them while this is in flight,
      // and a failure (say, an IdP outage) leaves them in place until the cooldown ends.
      fetchedAt = Date.now();
      refreshing = load()
        .then((fresh) => {
          keys = Promise.resolve(fresh);

          return fresh;
        })
        .finally(() => {
          refreshing = undefined;
        });
    }

    return (refresh && refreshing) || keys;
  };
}
