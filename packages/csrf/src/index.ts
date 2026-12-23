interface HeadersLike {
  get(name: string): string | null;
}

interface WebRequest {
  method: string;
  /** Absolute, as on a web `Request`. */
  url: string;
  headers: HeadersLike;
}

interface NodeRequest {
  /** Optional in Node's types; a request without one gets the full check. */
  method?: string | undefined;
  /** Node's `req.headers`: lowercase names. */
  headers: Record<string, string | string[] | undefined>;
}

/** A web `Request` (Hono, Next.js, Workers, Deno, Bun), or a Node / Express / Fastify request. */
export type RequestLike = WebRequest | NodeRequest;

export interface CsrfOptions {
  /**
   * Other origins whose requests may change state, e.g. `https://app.example.com` for a frontend on another
   * subdomain. Scheme, host and port must match. An invalid URL, or one without an origin such as `file:///`, throws.
   */
  trustedOrigins?: string[];
}

// These must not change state, so they pass from any origin.
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * False for a request that a browser sent from another origin with a state-changing method: answer it with 403.
 * True for GET, HEAD and OPTIONS, same-origin requests, trusted origins, and requests not sent by a browser.
 */
export function verifyOrigin(request: RequestLike, options: CsrfOptions = {}): boolean {
  // Parsed before anything else, so a bad entry throws on the first request instead of only on cross-origin ones.
  const trusted = (options.trustedOrigins ?? []).map((entry) => {
    const { origin } = new URL(entry);

    // file:, data: or chrome-extension: URLs have the origin "null", which every sandboxed iframe sends.
    if (origin === "null") throw new TypeError(`trustedOrigins entry has no origin: ${entry}`);

    return origin;
  });

  if (SAFE_METHODS.has(request.method?.toUpperCase() ?? "")) return true;

  const origin = header(request, "origin");

  if (origin !== undefined && trusted.includes(origin)) return true;

  const site = header(request, "sec-fetch-site");

  // "none" is a navigation the user started, such as a bookmark.
  if (site !== undefined) return site === "same-origin" || site === "none";

  // Neither header: not a browser (curl, a server, a webhook), so no one else's cookies ride along.
  if (origin === undefined) return true;

  // A browser without Sec-Fetch-Site. Hosts only: behind a proxy that terminates TLS the request URL says http.
  const source = /^https?:/i.test(origin) ? URL.parse(origin) : null;

  // Parsed with the Origin's scheme too, so a Host with that scheme's default port or uppercase letters still matches.
  return source !== null && URL.parse(`${source.protocol}//${host(request) ?? ""}`)?.host === source.host;
}

function isWeb(request: RequestLike): request is WebRequest {
  // Check the type: Node's `req.headers` is a plain object, and a client can send a header named "get".
  return typeof request.headers.get === "function";
}

function header(request: RequestLike, name: string): string | undefined {
  const value = isWeb(request) ? request.headers.get(name) : request.headers[name];

  return (Array.isArray(value) ? value[0] : value) ?? undefined;
}

function host(request: RequestLike): string | undefined {
  return isWeb(request) ? new URL(request.url).host : header(request, "host");
}
