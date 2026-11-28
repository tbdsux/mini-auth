# mini-auth

Small, zero-dependency auth libraries for Node 24+ and edge runtimes.

| Package                                                 | Description                                             |
| ------------------------------------------------------- | ------------------------------------------------------- |
| [`@tbdhdev/auth-oauth`](packages/oauth)                 | OAuth2 / OpenID Connect client                          |
| [`@tbdhdev/auth-oidc-provider`](packages/oidc-provider) | OpenID Connect provider (authorization server)          |
| [`@tbdhdev/auth-jwt`](packages/jwt)                     | JWT sign / verify and remote JWKS                       |
| [`@tbdhdev/auth-session`](packages/session)             | Stateless encrypted session cookies                     |
| [`@tbdhdev/auth-password`](packages/password)           | PBKDF2 password hashing                                 |
| [`@tbdhdev/auth-otp`](packages/otp)                     | HOTP / TOTP one-time passwords and recovery codes       |
| [`@tbdhdev/auth-passkey`](packages/passkey)             | WebAuthn (passkey) relying-party verification           |
| [`@tbdhdev/auth-magic-link`](packages/magic-link)       | Single-use login tokens for magic links and email codes |

[`examples/`](examples) has a small app for each, in Express, Hono, Next.js and TanStack Start.

## Development

```sh
pnpm install
pnpm check      # format:check + lint, then each package's typecheck + tests
pnpm format     # oxfmt
pnpm lint:fix   # oxlint autofix
```

Release a package by pushing a `<folder>@<version>` tag, e.g. `oauth@0.2.0` publishes `@tbdhdev/auth-oauth`.
