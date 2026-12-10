# @tbdhdev/auth

Zero-dependency auth building blocks for Node 24+ and edge runtimes, published as `@tbdhdev/auth-*` on npm. Each package does one job and runs on web-standard APIs only.

| Package                                                 | Description                                             |
| ------------------------------------------------------- | ------------------------------------------------------- |
| [`@tbdhdev/auth-oauth`](packages/oauth)                 | OAuth2 / OpenID Connect client                          |
| [`@tbdhdev/auth-oidc-provider`](packages/oidc-provider) | OpenID Connect provider (authorization server)          |
| [`@tbdhdev/auth-jwt`](packages/jwt)                     | JWT sign / verify and remote JWKS                       |
| [`@tbdhdev/auth-session`](packages/session)             | Stateless encrypted session cookies                     |
| [`@tbdhdev/auth-password`](packages/password)           | PBKDF2 password hashing and breached-password checks    |
| [`@tbdhdev/auth-otp`](packages/otp)                     | HOTP / TOTP one-time passwords and recovery codes       |
| [`@tbdhdev/auth-passkey`](packages/passkey)             | WebAuthn (passkey) relying-party verification           |
| [`@tbdhdev/auth-magic-link`](packages/magic-link)       | Single-use login tokens for magic links and email codes |
| [`@tbdhdev/auth-csrf`](packages/csrf)                   | CSRF protection from Fetch Metadata and Origin headers  |
| [`@tbdhdev/auth-rate-limit`](packages/rate-limit)       | Fixed-window rate limiting with pluggable storage       |
| [`@tbdhdev/auth-api-key`](packages/api-key)             | Prefixed, checksummed API keys stored as SHA-256 hashes |

[`examples/`](examples) has a small app for each, in Express, Hono, Next.js and TanStack Start, and one that uses several together.

## Development

```sh
pnpm install
pnpm check      # format:check + lint, then each package's typecheck + tests
pnpm format     # oxfmt
pnpm lint:fix   # oxlint autofix
```

[`packages/core`](packages/core) is an internal workspace package of helpers the others share (base64url, SHA-256, random tokens, constant-time compare). It is never published to npm: each package lists it as a devDependency and its build inlines it.

Release a package by pushing a `<folder>@<version>` tag, e.g. `oauth@0.2.0` publishes `@tbdhdev/auth-oauth`.
