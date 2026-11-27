# mini-auth

Small, zero-dependency auth libraries for Node 24+ and edge runtimes.

| Package                                             | Description                                    |
| --------------------------------------------------- | ---------------------------------------------- |
| [`mini-oauth`](packages/mini-oauth)                 | OAuth2 / OpenID Connect client                 |
| [`mini-oidc-provider`](packages/mini-oidc-provider) | OpenID Connect provider (authorization server) |

## Development

```sh
pnpm install
pnpm check      # format:check + lint, then each package's typecheck + tests
pnpm format     # oxfmt
pnpm lint:fix   # oxlint autofix
```

Release a package by pushing a `<package>@<version>` tag, e.g. `mini-oauth@0.2.0`.
