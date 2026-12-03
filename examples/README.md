# Examples

One small app per library. Each keeps its data in memory and is meant to be read, not deployed.

| Example                                            | Library                       | Framework      | Shows                                                                        |
| -------------------------------------------------- | ----------------------------- | -------------- | ---------------------------------------------------------------------------- |
| [`express-session`](express-session)               | `@tbdhdev/auth-session`       | Express        | Sealed session cookie: sign in by name, count visits, sign out               |
| [`express-password`](express-password)             | `@tbdhdev/auth-password`      | Express        | Email and password sign-up and sign-in, rehashing on sign-in                 |
| [`hono-jwt`](hono-jwt)                             | `@tbdhdev/auth-jwt`           | Hono           | Issue ES256 tokens, publish a JWKS, verify bearer tokens against it          |
| [`hono-csrf`](hono-csrf)                           | `@tbdhdev/auth-csrf`          | Hono           | A form that works from the app and is blocked from an attacker's page        |
| [`hono-oidc-provider`](hono-oidc-provider)         | `@tbdhdev/auth-oidc-provider` | Hono           | An OpenID Connect provider plus a `@tbdhdev/auth-oauth` client that signs in |
| [`nextjs-oauth`](nextjs-oauth)                     | `@tbdhdev/auth-oauth`         | Next.js        | Sign in with GitHub                                                          |
| [`nextjs-magic-link`](nextjs-magic-link)           | `@tbdhdev/auth-magic-link`    | Next.js        | Magic link and email code sign-in; the "email" is printed to the console     |
| [`tanstack-start-passkey`](tanstack-start-passkey) | `@tbdhdev/auth-passkey`       | TanStack Start | Create a passkey, then sign in with it (usernameless)                        |
| [`tanstack-start-otp`](tanstack-start-otp)         | `@tbdhdev/auth-otp`           | TanStack Start | Authenticator app setup with a QR code, TOTP sign-in, recovery codes         |

The apps that sign users in keep them signed in with `@tbdhdev/auth-session`. The UIs are styled with Tailwind CSS: built by PostCSS in Next.js and by the Vite plugin in TanStack Start, while the Express and Hono pages, plain HTML strings, load Tailwind's in-browser build from a CDN.

Each shortcut a real app must replace (in-memory storage, generated signing keys, the console "email") is marked with a `shortcut:` comment.

## Run one

The examples import the libraries' builds, so install and build once from the repo root:

```sh
pnpm install
pnpm build
```

Then follow the README in the example's folder. Most come down to:

```sh
cd examples/express-session
cp .env.example .env
pnpm dev
```

Every example serves on http://localhost:3000 (`hono-csrf` also on 3001, for its attacker page), so run one at a time.

Every `.env.example` except `hono-jwt`'s has `SESSION_SECRET`. Leaving it empty works, but each start then makes a random secret, which signs everyone out. To keep sessions across restarts, set it to 32 or more characters (`openssl rand -base64 32`). `.env` is gitignored.
