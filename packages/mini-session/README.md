# mini-session

Zero-dependency stateless encrypted session cookies for Node 24+ and edge runtimes. Built only on Web Crypto.

The session data lives in the cookie itself, encrypted and authenticated with AES-256-GCM, so there is no session store. Opinions: tokens always expire, secrets rotate without logging anyone out, and `unseal` returns `null` (never throws) for anything it cannot trust.

## Usage

```ts
import { parseCookies, seal, serializeCookie, unseal } from "mini-session";

const secrets = [env.SESSION_SECRET]; // at least 32 characters, e.g. `openssl rand -base64 32`
const maxAge = 60 * 60 * 24 * 7; // seconds

// Sign in: seal the data and set the cookie.
const token = await seal({ userId: user.id }, { secrets, maxAge });
response.headers.append("set-cookie", serializeCookie("session", token, { maxAge }));

// Each request: null when the cookie is missing, tampered with, expired or sealed by an unknown secret.
const session = await unseal<{ userId: string }>(parseCookies(request.headers.get("cookie")).session, { secrets });

// Sign out: expire the cookie.
response.headers.append("set-cookie", serializeCookie("session", "", { maxAge: 0 }));
```

`seal` takes anything `JSON.stringify` can hold. To extend a session, seal it again and set a fresh cookie.

## Key rotation

`secrets` is a list, newest first. The first secret seals new tokens; every secret is tried when unsealing. To rotate, put the new secret in front and keep the old one until its tokens have expired (`maxAge`), then remove it:

```ts
const secrets = [env.SESSION_SECRET, env.SESSION_SECRET_OLD];
```

Removing a secret is also the only way to revoke tokens before they expire: being stateless, a sealed token stays valid until then.

## Cookies

`serializeCookie(name, value, options)` builds a `Set-Cookie` value with secure defaults: `HttpOnly`, `Secure`, `SameSite=Lax` and `Path=/`. Pass `maxAge` (seconds) for a persistent cookie; without it the cookie ends with the browser session. Override with `httpOnly`, `secure`, `sameSite`, `path` and `domain`. The value is URI-encoded, and names or attributes that could inject header text throw.

`parseCookies(header)` turns a `Cookie` header (or `null`) into an object of decoded values. When a name repeats, the first one wins.

**Size limit:** browsers cap a cookie at about 4 KB, name and attributes included, and silently drop larger ones. Encryption and base64url add about a third to the JSON plus ~80 characters, so keep sessions small (ids, not profiles) and check `token.length` if the data can grow.

## Token format

`v1.<key id>.<iv + ciphertext>`, each part base64url. HKDF-SHA256 derives a 256-bit AES-GCM key and a 6-byte key id from each secret; the id picks the secret without trying them all. The IV is 12 random bytes, the expiry is inside the ciphertext, and the `v1.<key id>` header is authenticated as additional data.

## Runtimes

The library uses only web-standard APIs (`crypto.subtle`, `btoa`, `TextEncoder`), and the build is platform-neutral ES2022, so it runs on Node 24+, Deno, Bun and edge runtimes such as Cloudflare Workers. In a browser, `crypto.subtle` needs HTTPS or `localhost`, but sessions belong on the server.
