# @tbdhdev/auth-session

Zero-dependency stateless encrypted session cookies for Node 24+ and edge runtimes. Built only on Web Crypto.

The session data lives in the cookie itself, encrypted and authenticated with AES-256-GCM, so there is no session store. When you need to revoke sessions one by one, [database sessions](#database-sessions) keep them in Better Auth's `session` table instead. Opinions: tokens always expire, secrets rotate without logging anyone out, and `unseal` returns `null` (never throws) for anything it cannot trust.

## Install

```sh
npm install @tbdhdev/auth-session
```

## Usage

`createSession` reads and writes the session cookie on web-standard requests, so it works the same in every framework:

```ts
import { createSession } from "@tbdhdev/auth-session";

const session = createSession<{ userId: string }>({
  secrets: [env.SESSION_SECRET], // at least 32 characters, e.g. `openssl rand -base64 32`
  maxAge: 60 * 60 * 24 * 7, // seconds
});

// Each request: null when the cookie is missing, tampered with, expired or sealed by an unknown secret.
const data = await session.get(request);

// Sign in: a `Set-Cookie` value for the sealed data.
response.headers.append("Set-Cookie", await session.commit({ userId: user.id }));

// Sign out: a `Set-Cookie` value that expires the cookie.
response.headers.append("Set-Cookie", session.destroy());
```

`get` takes a `Request`, `Headers`, a Node, Express or Fastify request, or the `Cookie` header itself. `commit` takes anything `JSON.stringify` can hold; to extend a session, commit it again.

Options: `secrets` and `maxAge` (required), `cookieName` (default `"session"`) and `cookie`, the attributes from [Cookies](#cookies) (`domain`, `path`, `httpOnly`, `secure`, `sameSite`). A bad cookie name or attribute, invalid `secrets`, or a `maxAge` that isn't a positive integer throws when the session is created, not mid-request.

## Frameworks

The core covers Hono, Next.js middleware and route handlers, Remix / React Router, SvelteKit, Astro, Nuxt / H3, TanStack Start, Cloudflare Workers, Express, Fastify and Node `http`, each in a line or two. Next.js server components and server actions only see the `cookies()` store, so they get an adapter: `@tbdhdev/auth-session/next`.

### Next.js

```ts
// lib/session.ts
import { cookies } from "next/headers";
import { nextSession } from "@tbdhdev/auth-session/next";

export const session = nextSession<{ userId: string }>({ secrets: [process.env.SESSION_SECRET!], maxAge, cookies });

// Server components, server actions and route handlers:
const data = await session.get();

// Server actions and route handlers (Next.js forbids setting cookies while rendering):
await session.commit({ userId: user.id });
await session.destroy();
```

In middleware (`proxy.ts`), use the core: `await session.get(request)` and `response.headers.append("Set-Cookie", await session.commit(data))`.

### Hono

```ts
app.get("/me", async (c) => c.json(await session.get(c.req.raw)));

app.post("/login", async (c) => {
  c.header("Set-Cookie", await session.commit({ userId }), { append: true });

  return c.redirect("/");
});
```

### Express, Fastify and Node `http`

```ts
const data = await session.get(req); // also Fastify's `request`

res.append("Set-Cookie", await session.commit({ userId })); // Express
reply.header("Set-Cookie", await session.commit({ userId })); // Fastify
res.appendHeader("Set-Cookie", await session.commit({ userId })); // Node http
```

### Remix / React Router

```ts
export async function loader({ request }: Route.LoaderArgs) {
  return { user: await session.get(request) };
}

export async function action({ request }: Route.ActionArgs) {
  return redirect("/", { headers: { "Set-Cookie": await session.commit({ userId }) } });
}
```

### SvelteKit

```ts
// hooks.server.ts
export const handle: Handle = async ({ event, resolve }) => {
  event.locals.session = await session.get(event.request);

  return resolve(event);
};

// +server.ts endpoints return a Response:
return new Response(null, { status: 204, headers: { "Set-Cookie": await session.commit({ userId }) } });
```

Form actions and `load` can only set cookies through `cookies.set`, so seal the data directly there, with the cookie name as `purpose` so `session.get` accepts it: `cookies.set("session", await seal({ userId }, { secrets, maxAge, purpose: "session" }), { path: "/", maxAge })`.

### Astro

```ts
// src/middleware.ts
export const onRequest = defineMiddleware(async (context, next) => {
  context.locals.session = await session.get(context.request);

  return next();
});

// Pages and endpoints:
Astro.response.headers.append("Set-Cookie", await session.commit({ userId }));
```

### Nuxt / H3

```ts
export default defineEventHandler(async (event) => {
  const data = await session.get(event.headers);

  appendResponseHeader(event, "Set-Cookie", await session.commit({ userId }));
});
```

### TanStack Start

```ts
import { appendResponseHeader, getRequestHeader } from "@tanstack/react-start/server";

const data = await session.get(getRequestHeader("cookie"));

appendResponseHeader("Set-Cookie", await session.commit({ userId }));
```

Server routes receive `{ request }` and return a `Response`, like Cloudflare Workers.

### Cloudflare Workers

```ts
export default {
  async fetch(request, env) {
    const data = await session.get(request);

    return new Response(null, { status: 204, headers: { "Set-Cookie": await session.commit({ userId }) } });
  },
};
```

## Database sessions

A sealed cookie can't be revoked on its own: it stays valid until it expires. When you need that, for "sign out of this device" or a list of active sessions, keep sessions in Better Auth's `session` table. The cookie then holds only a random token, and the table holds its SHA-256 hash, so a leaked table can't be used to sign in:

```ts
import { createDatabaseSession } from "@tbdhdev/auth-session";

const sessions = createDatabaseSession({ maxAge: 60 * 60 * 24 * 30 }); // seconds

// Sign in: insert the row, send the cookie.
const { session: row, cookie } = await sessions.create(user.id, {
  ipAddress, // optional, e.g. from your proxy's header
  userAgent: request.headers.get("user-agent") ?? undefined,
});
await db.insert(session).values(row);
response.headers.append("Set-Cookie", cookie);

// Each request: the row for the cookie, or null when it is missing, unknown or expired.
const current = await sessions.get(request, (token) => db.query.session.findFirst({ where: eq(session.token, token) }));

// Sign out: delete the row, and the cookie.
if (current) await db.delete(session).where(eq(session.id, current.id));
response.headers.append("Set-Cookie", sessions.destroy());
```

`create` returns a `session` row: `{ id, token, userId, expiresAt, ipAddress, userAgent, createdAt, updatedAt }`, with the token's hash in `token`. `get` takes the same sources as `createSession`'s `get`, skips `find` for a missing or malformed cookie, and checks `expiresAt` itself. `find` may return `expiresAt` as a `Date`, an ISO string or milliseconds, so a row from a JSON store (Redis, KV) works as it is. Every request reads the table, so keep `token` unique (Better Auth's schema does). To sign a user out everywhere, delete their rows by `userId`. Sessions don't slide: create a new one to extend it. Expired rows stay until you delete them (`DELETE FROM session WHERE expires_at <= now()`).

Options: `maxAge` (required), `cookieName` (default `"session"`) and `cookie`, as for `createSession`; no secrets are needed.

## Low-level API

`seal(undefined)` unseals to `null`. `seal`, `unseal`, `serializeCookie` and `parseCookies` are what `createSession` is built on, for anything it does not cover. Pass a `purpose` (`createSession` uses the cookie name) when several kinds of token share the secrets: a token only unseals with the purpose it was sealed for, so a half-finished sign-in can't be passed off as a session. A token sealed without a purpose only unseals without one:

```ts
import { parseCookies, seal, serializeCookie, unseal } from "@tbdhdev/auth-session";

const token = await seal({ userId: user.id }, { secrets, maxAge, purpose: "session" });
response.headers.append("set-cookie", serializeCookie("session", token, { maxAge }));

const cookies = parseCookies(request.headers.get("cookie"));
const data = await unseal<{ userId: string }>(cookies.session, { secrets, purpose: "session" });

response.headers.append("set-cookie", serializeCookie("session", "", { maxAge: 0 }));
```

## Key rotation

`secrets` is a list, newest first. The first secret seals new tokens; every secret is tried when unsealing. To rotate, put the new secret in front and keep the old one until its tokens have expired (`maxAge`), then remove it:

```ts
const secrets = [env.SESSION_SECRET, env.SESSION_SECRET_OLD];
```

Removing a secret is also the only way to revoke tokens before they expire: being stateless, a sealed token stays valid until then. To revoke sessions one by one, use [database sessions](#database-sessions).

## Cookies

`serializeCookie(name, value, options)` builds a `Set-Cookie` value with secure defaults: `HttpOnly`, `Secure`, `SameSite=Lax` and `Path=/`. Pass `maxAge` (seconds) for a persistent cookie; without it the cookie ends with the browser session. Override with `httpOnly`, `secure`, `sameSite`, `path` and `domain`. The value is URI-encoded, and names or attributes that could inject header text throw. `sameSite` must be `"Strict"`, `"Lax"` or `"None"`, and `"None"` throws without `secure` (browsers drop such cookies).

`parseCookies(header)` turns a `Cookie` header (or `null`) into an object of decoded values. When a name repeats, the first one wins.

**Size limit:** browsers cap a cookie at about 4 KB, name and attributes included, and silently drop larger ones. Encryption and base64url add about a third to the JSON plus ~80 characters, so keep sessions small (ids, not profiles). `commit` and `serializeCookie` throw when the cookie is over 4096 bytes, instead of leaving the user signed out with no error. If you set a sealed token as a cookie yourself, check its length.

**Name prefixes:** browsers also silently drop a `__Secure-` cookie without `secure`, and a `__Host-` cookie without `secure`, with a `domain`, or with a `path` other than `/`. Those combinations throw too, when the session is created.

## Token format

`v1.<key id>.<iv + ciphertext>`, each part base64url. HKDF-SHA256 derives a 256-bit AES-GCM key and a 6-byte key id from each secret; the id picks the secret without trying them all. The IV is 12 random bytes, the expiry is inside the ciphertext, and the `v1.<key id>` header, followed by `.<purpose>` when there is one, is authenticated as additional data.

## Runtimes

The library uses only web-standard APIs (`crypto.subtle`, `btoa`, `TextEncoder`), and the build is platform-neutral ES2022, so it runs on Node 24+, Deno, Bun and edge runtimes such as Cloudflare Workers. In a browser, `crypto.subtle` needs HTTPS or `localhost`, but sessions belong on the server.
