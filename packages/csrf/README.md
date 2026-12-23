# @tbdhdev/auth-csrf

Zero-dependency CSRF protection for Node 24+ and edge runtimes. It reads the `Sec-Fetch-Site` and `Origin` headers that browsers attach to every request, so there are no tokens, cookies or hidden form fields to manage. The rules are the ones Go 1.25 ships as `net/http.CrossOriginProtection`.

## Install

```sh
npm install @tbdhdev/auth-csrf
```

## Usage

Call `verifyOrigin` before any handler that changes state, and answer `false` with 403:

```ts
import { verifyOrigin } from "@tbdhdev/auth-csrf";

// Hono
app.use(async (c, next) => (verifyOrigin(c.req.raw) ? next() : c.text("Cross-origin request blocked", 403)));

// Next.js route handler, Cloudflare Workers, Deno, Bun: anything with a web Request
if (!verifyOrigin(request)) return new Response("Cross-origin request blocked", { status: 403 });

// Express (or Node's http, Fastify): reads req.method and req.headers
app.use((req, res, next) => (verifyOrigin(req) ? next() : res.status(403).send("Cross-origin request blocked")));
```

Next.js server actions already check `Origin` themselves; this is for your own route handlers and other frameworks.

## What passes

`verifyOrigin(request, options?)` returns `true` for:

- **GET, HEAD and OPTIONS**, from anywhere. Keep them free of side effects.
- **`Sec-Fetch-Site: same-origin`**, and **`none`** (a navigation the user started, such as a bookmark).
- **An `Origin` in `trustedOrigins`.**
- **Requests with neither header.** Browsers send at least one on a cross-origin POST, so these come from curl, servers and webhooks, which can't carry someone else's cookies.
- **Without `Sec-Fetch-Site`, an `Origin` whose host matches the request's.** Older browsers (Safari before 16.4) send only `Origin`. Only hosts are compared, since behind a proxy that terminates TLS the app sees `http://`. A web `Request`'s host comes from its URL; a Node request's from its `Host` header. Letter case and the scheme's default port (`example.com:443`, which some proxies send) make no difference.

Everything else returns `false`: `Sec-Fetch-Site: same-site` or `cross-site`, and an `Origin` for another host, port or `null` (sandboxed iframes).

`same-site` is refused on purpose. A sibling subdomain (`blog.example.com` posting to `app.example.com`), or another port on the same host, is the same site, so `SameSite=Lax` cookies still go along with its requests. Allow the ones you own with `trustedOrigins`.

## Options

- `trustedOrigins`: origins whose state-changing requests pass, e.g. `["https://app.example.com"]` for a frontend on another subdomain. Scheme, host and port must match the browser's `Origin` exactly; a trailing slash or path is ignored. An entry that isn't a URL, or has no origin (`file:`, `data:`, `chrome-extension:`, whose origin is `null` like a sandboxed iframe's), throws.

## Why no tokens

A CSRF token proves a form came from your page. `Sec-Fetch-Site` says the same thing directly, and every major browser sends it (Chrome 76+, Firefox 90+, Safari 16.4+), with `Origin` as the fallback for older ones. Tokens add state, a hidden field per form and a header per `fetch`, for no extra protection in those browsers.

## Not covered

- **XSS.** Script running on your own origin sends same-origin requests; no CSRF defense stops that.
- **GET handlers that change state.** They pass, by design.
- **Browsers that send neither header.** Only very old ones; they pass like any non-browser client.
- **Your own host over plain http, in browsers without `Sec-Fetch-Site`.** Since only hosts are compared, a page someone on the network serves as `http://app.example.com` passes for `https://app.example.com`. Send `Strict-Transport-Security`, so browsers never load it.
- **CORS.** This decides whether to act on a request, not which responses another origin may read.

## Runtimes

The same build runs on Node 24+, Deno, Bun, browsers and edge runtimes such as Cloudflare Workers and Vercel Edge: the library uses only web-standard APIs, and the build is platform-neutral ES2022.
