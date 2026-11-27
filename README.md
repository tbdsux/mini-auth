# mini-auth

Small, zero-dependency auth libraries for Node 24+ and edge runtimes.

| Package                                             | Description                                             |
| --------------------------------------------------- | ------------------------------------------------------- |
| [`mini-oauth`](packages/mini-oauth)                 | OAuth2 / OpenID Connect client                          |
| [`mini-oidc-provider`](packages/mini-oidc-provider) | OpenID Connect provider (authorization server)          |
| [`mini-jwt`](packages/mini-jwt)                     | JWT sign / verify and remote JWKS                       |
| [`mini-session`](packages/mini-session)             | Stateless encrypted session cookies                     |
| [`mini-password`](packages/mini-password)           | PBKDF2 password hashing                                 |
| [`mini-otp`](packages/mini-otp)                     | HOTP / TOTP one-time passwords and recovery codes       |
| [`mini-passkey`](packages/mini-passkey)             | WebAuthn (passkey) relying-party verification           |
| [`mini-magic-link`](packages/mini-magic-link)       | Single-use login tokens for magic links and email codes |

[`examples/`](examples) has a small app for each, in Express, Hono, Next.js and TanStack Start.

## Development

```sh
pnpm install
pnpm check      # format:check + lint, then each package's typecheck + tests
pnpm format     # oxfmt
pnpm lint:fix   # oxlint autofix
```

Release a package by pushing a `<package>@<version>` tag, e.g. `mini-oauth@0.2.0`.
