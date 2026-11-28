# mini-auth

pnpm monorepo of small, zero-dependency auth libraries for Node 24+ and edge runtimes. Each package lives in `packages/<name>`; dependencies are dev-only. Format and lint tooling live at the root; each package has its own `tsconfig.json`, build and tests.

- `packages/mini-oauth`: OAuth2 / OpenID Connect client.
- `packages/mini-otp`: HOTP / TOTP one-time passwords and recovery codes.
- `packages/mini-passkey`: WebAuthn (passkey) relying-party verification.
- `packages/mini-jwt`: JWT sign / verify and remote JWKS.
- `packages/mini-session`: stateless encrypted session cookies.
- `packages/mini-password`: PBKDF2 password hashing via Web Crypto.
- `packages/mini-magic-link`: single-use, expiring login tokens for magic links and email codes.
- `packages/mini-oidc-provider`: OpenID Connect provider (authorization server).

mini-oauth verifies id_tokens with mini-jwt by importing its source by relative path (`../../mini-jwt/src/index.ts`): tsdown inlines it, so the published package keeps zero dependencies, and tests and typecheck need no build. Keep mini-jwt types out of mini-oauth's public API.

`examples/<framework>-<library>` holds one demo app per library (Express, Hono, Next.js, TanStack Start). They import each package's `dist`, so run `pnpm build` first; they have a `typecheck` script but no `check`, so `pnpm check` only formats and lints them.

Library code (`packages/*/src/`, except tests) must use only web-standard APIs: no `node:` imports, `Buffer` or `process`. `tsconfig.json` type-checks it without Node types to enforce this; tests use `tsconfig.test.json`. Fetches use `redirect: "manual"`, never `"error"` (Cloudflare Workers rejects it).

## Commands

- `pnpm check` (root): format check, lint, then every package's `check` (typecheck, tests, and for mini-oauth and mini-password the workerd edge test). Run before finishing a change.
- `pnpm format` and `pnpm lint:fix` (root): apply formatting and the blank-line rule.
- `pnpm --filter <name> <script>`: run one package's script, e.g. `pnpm --filter mini-oauth test`.
- Release: push a `<package>@<version>` tag, e.g. `mini-oauth@0.2.0`.

## Code style

Separate each piece of logic with a blank line (enforced by `@stylistic/padding-line-between-statements` in `.oxlintrc.json`):

```ts
// not
const code = query.get("code");
if (!code) throw new Error("no code");
if (iss !== issuer) throw new Error("bad iss");
return exchange(code);

// yes
const code = query.get("code");

if (!code) throw new Error("no code");

if (iss !== issuer) throw new Error("bad iss");

return exchange(code);
```

- Blank line before and after `if`, `for`, `while`, `switch`, `try` and blocks.
- Blank line before `return`, and after a run of `const` / `let`.
- Consecutive declarations, and consecutive plain calls like `query.set(...)`, stay grouped.
