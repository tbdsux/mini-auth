import type { FetchLike, OAuth2Client, OAuth2Tokens } from "./client.ts";

export interface AuthFetchOptions {
  client: OAuth2Client;
  /** Origins that may receive the access token, e.g. `["https://api.example.com"]`. Other URLs are refused. */
  origins: string[];
  /** Gets brand-new tokens when none are stored or refresh fails, e.g. `() => client.clientCredentials()`. */
  getNewToken: () => Promise<OAuth2Tokens>;
  /** Loads previously stored tokens, called once. */
  getStoredToken?: () => OAuth2Tokens | undefined | Promise<OAuth2Tokens | undefined>;
  /** Persists tokens whenever they change. */
  storeToken?: (tokens: OAuth2Tokens) => void | Promise<void>;
  /** Renew this many seconds before the access token expires. Default 30. */
  skewSeconds?: number;
  fetch?: FetchLike;
}

/**
 * Returns a `fetch` that sends the access token, renews it before it expires,
 * and retries once on a 401. Concurrent renewals share one token request.
 */
export function createAuthFetch(options: AuthFetchOptions): FetchLike {
  const skew = (options.skewSeconds ?? 30) * 1000;
  const send = options.fetch ?? ((input, init) => fetch(input, init));
  let tokens: Promise<OAuth2Tokens | undefined> | undefined;
  let renewing: Promise<OAuth2Tokens> | undefined;

  const renew = (old: OAuth2Tokens | undefined): Promise<OAuth2Tokens> =>
    (renewing ??= (async () => {
      const next = old?.refreshToken
        ? await options.client.refresh(old).catch(() => options.getNewToken())
        : await options.getNewToken();

      await options.storeToken?.(next);
      tokens = Promise.resolve(next);

      return next;
    })().finally(() => {
      renewing = undefined;
    }));

  const current = async (): Promise<OAuth2Tokens> => {
    const stored = await (tokens ??= Promise.resolve(options.getStoredToken?.()));

    if (stored && (!stored.expiresAt || stored.expiresAt.getTime() - skew > Date.now())) return stored;

    return renew(stored);
  };

  const withToken = (request: Request, token: OAuth2Tokens): Promise<Response> => {
    const headers = new Headers(request.headers);

    headers.set("authorization", `Bearer ${token.accessToken}`);

    return send(new Request(request, { headers }));
  };

  return async (input, init) => {
    const request = new Request(input, init);

    if (!options.origins.includes(new URL(request.url).origin)) {
      throw new Error(`${request.url} is not in \`origins\`; the access token was not sent`);
    }

    const retry = request.clone();
    const used = await current();
    const res = await withToken(request, used);

    if (res.status !== 401) return res;

    // Another request may have renewed the token while this one was in flight.
    const latest = await tokens;

    return withToken(retry, latest && latest !== used ? latest : await renew(used));
  };
}
