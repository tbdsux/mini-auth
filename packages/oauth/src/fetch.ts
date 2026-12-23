import type { FetchLike, OAuth2Client, OAuth2Tokens } from "./client.ts";
import { OAuth2Error } from "./errors.ts";

export interface AuthFetchOptions {
  client: OAuth2Client;
  /** Origins that may receive the access token, e.g. `["https://api.example.com"]`. Other URLs are refused. */
  origins: string[];
  /** Gets brand-new tokens when none are stored or refresh fails, e.g. `() => client.clientCredentials()`. */
  getNewToken: () => Promise<OAuth2Tokens>;
  /** Loads previously stored tokens, called once. */
  getStoredToken?: () => OAuth2Tokens | undefined | Promise<OAuth2Tokens | undefined>;
  /** Persists tokens whenever they change. If it throws, so does that call; later calls use the new tokens unsaved. */
  storeToken?: (tokens: OAuth2Tokens) => void | Promise<void>;
  /** Renew this many seconds before the access token expires. Default 30. */
  skewSeconds?: number;
  fetch?: FetchLike;
}

/**
 * Returns a `fetch` that sends the access token (with a DPoP proof when it is DPoP-bound), renews it before it
 * expires, and retries once on a 401. Concurrent renewals share one token request.
 */
export function createAuthFetch(options: AuthFetchOptions): FetchLike {
  const skew = (options.skewSeconds ?? 30) * 1000;
  const send = options.fetch ?? ((input, init) => fetch(input, init));
  // Compared as origins, so "https://API.example.com/" matches too.
  const origins = new Set(options.origins.map((origin) => new URL(origin).origin));
  let tokens: Promise<OAuth2Tokens | undefined> | undefined;
  let renewing: Promise<OAuth2Tokens> | undefined;

  const renew = (old: OAuth2Tokens | undefined): Promise<OAuth2Tokens> =>
    (renewing ??= (async () => {
      const next = old?.refreshToken
        ? await options.client.refresh(old).catch(() => options.getNewToken())
        : await options.getNewToken();

      // Kept before saving: the old refresh token may be spent, so a failed save must not lose the new one.
      tokens = Promise.resolve(next);
      await options.storeToken?.(next);

      return next;
    })().finally(() => {
      renewing = undefined;
    }));

  const current = async (): Promise<OAuth2Tokens> => {
    // A failed load (e.g. storage briefly down) is retried on the next call instead of cached.
    tokens ??= Promise.resolve()
      .then(options.getStoredToken)
      .catch((error: unknown) => {
        tokens = undefined;
        throw error;
      });

    const stored = await tokens;

    // `new Date` also accepts the ISO string that JSON storage turns a Date into.
    if (stored && (!stored.expiresAt || new Date(stored.expiresAt).getTime() - skew > Date.now())) return stored;

    return renew(stored);
  };

  const sendWith = async (request: Request, token: OAuth2Tokens): Promise<Response> => {
    const headers = new Headers(request.headers);
    const dpop = isBound(token) ? options.client.options.dpop : undefined;

    // Sent as Bearer instead, it would be refused, or accepted by an API that ignores the binding.
    if (isBound(token) && !dpop) throw new Error("The access token is DPoP-bound, but the client has no `dpop` key");

    // A DPoP-bound token goes with a fresh proof for this request (RFC 9449 §7).
    if (dpop) headers.set("dpop", await dpop.proof(request.method, request.url, token.accessToken));

    headers.set("authorization", `${dpop ? "DPoP" : "Bearer"} ${token.accessToken}`);

    // `manual`, not followed: a redirect could carry the token, proof and body to an origin outside `origins`.
    const res = await send(new Request(request, { headers, redirect: "manual" }));

    // Browsers and Deno hide a manual redirect as an opaque response with status 0.
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel();

      throw new OAuth2Error(
        "invalid_response",
        `${request.url} redirected; the access token is not sent on`,
        res.status,
      );
    }

    dpop?.saveNonce(request.url, res);

    return res;
  };

  const withToken = async (request: Request, token: OAuth2Tokens): Promise<Response> => {
    if (!isBound(token)) return sendWith(request, token);

    return withCopy(request, async (copy) => {
      const res = await sendWith(request, token);

      // RFC 9449 §9: the server only wants a proof with the nonce it just sent; the token is fine.
      if (res.status !== 401 || !/use_dpop_nonce/.test(res.headers.get("www-authenticate") ?? "")) return res;

      await res.body?.cancel();

      return sendWith(copy, token);
    });
  };

  return async (input, init) => {
    const request = new Request(input, init);

    if (!origins.has(new URL(request.url).origin)) {
      throw new Error(`${request.url} is not in \`origins\`; the access token was not sent`);
    }

    const used = await current();

    return withCopy(request, async (copy) => {
      const res = await withToken(request, used);

      if (res.status !== 401) return res;

      // Free the connection: an unread body keeps it open in Node and Workers.
      await res.body?.cancel();

      // Another request may have renewed the token while this one was in flight.
      const latest = await tokens;

      return withToken(copy, latest && latest !== used ? latest : await renew(used));
    });
  };
}

function isBound(token: OAuth2Tokens): boolean {
  return token.tokenType.toLowerCase() === "dpop";
}

/** Runs `use` with a copy of `request` to send again if needed, and releases the copy's body if it was not sent. */
async function withCopy(request: Request, use: (copy: Request) => Promise<Response>): Promise<Response> {
  const copy = request.clone();

  try {
    return await use(copy);
  } finally {
    // A copy that was sent has a locked body, which this leaves alone. Not awaited: a tee branch's cancel can wait on
    // the other branch.
    copy.body?.cancel().catch(() => {});
  }
}
