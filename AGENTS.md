# @tbdhdev/auth

Monorepo of small, zero-dependency auth libraries for Node 24+ and edge runtimes. Each package lives in `packages/<name>` and is published as `@tbdhdev/auth-<name>`; dependencies are dev-only. Format and lint tooling live at the root; each package has its own `tsconfig.json`, build and tests.

- `packages/oauth`: OAuth2 / OpenID Connect client.
- `packages/otp`: HOTP / TOTP one-time passwords and recovery codes.
- `packages/passkey`: WebAuthn (passkey) relying-party verification.
- `packages/jwt`: JWT sign / verify and remote JWKS.
- `packages/session`: stateless encrypted session cookies.
- `packages/password`: PBKDF2 (Web Crypto) and scrypt (pure TypeScript) password hashing, and breached-password checks (Have I Been Pwned).
- `packages/magic-link`: single-use, expiring login tokens for magic links and email codes.
- `packages/csrf`: CSRF protection from the `Sec-Fetch-Site` and `Origin` headers, no tokens.
- `packages/oidc-provider`: OpenID Connect provider (authorization server).
- `packages/rate-limit`: fixed-window rate limiting with a pluggable atomic store.
- `packages/api-key`: prefixed, checksummed API keys, stored only as SHA-256 hashes.
- `packages/core`: internal workspace package (`private`, never published to npm). Shared helpers: base64url encode / strict decode, `sha256`, `randomToken`, `timingSafeEqual`, `isObject`. Use these instead of writing new copies.

Packages use `packages/core` (package name `@tbdhdev/auth-core`) as a `"@tbdhdev/auth-core": "workspace:*"` devDependency and `import ... from "@tbdhdev/auth-core"`. Its `exports` point at `src/index.ts`, so tests and typecheck need no build, and tsdown inlines devDependencies, so every published package keeps zero dependencies. The oauth package verifies id_tokens with the jwt package by importing its source by relative path (`../../jwt/src/index.ts`), which tsdown inlines the same way; otp imports password's source the same way for recovery-code hashes. Never re-export core, jwt or password from another package's public API.

Libraries never query a database. Packages that need storage build and accept rows of Better Auth's (1.7) schema: field names are its columns (`verification`, `session`, `account`, `twoFactor`, `passkey`, `apikey`, `rateLimit`), values are this repo's formats (SHA-256 token hashes, PBKDF2, base64url). Each row a library builds has `id: crypto.randomUUID()` and its timestamps; the app adds `userId` / `referenceId` and `name`. oidc-provider keeps its own store interface and tables.

`examples/<framework>-<library>` holds one demo app per library (Express, Hono, Next.js, TanStack Start); `examples/hono-identity-provider` combines several. They import each package's `dist`, so run `pnpm build` first; they have a `typecheck` script but no `check`, so `pnpm check` only formats and lints them.

`docs` is the Astro Starlight site (`@tbdhdev/auth-docs`, private). Its pages are generated from the root, `examples` and package READMEs by `docs/scripts/sync.ts` on `dev` and `build`, and are gitignored, so edit the READMEs for those. Hand-written pages, such as `guides/database.mdx` (the Better Auth schema in Drizzle, Prisma and SQL, plus the rate-limit and oidc-provider stores), live in `docs/src/content/docs`; keep that page in step with the rows the libraries build. Run it with `pnpm --filter @tbdhdev/auth-docs dev`.

Library code (`packages/*/src/`, except tests) must use only web-standard APIs: no `node:` imports, `Buffer` or `process`. `tsconfig.lib.json` type-checks it without Node types to enforce this; tests use `tsconfig.test.json`. `tsconfig.json` only references both, so editors give each file the right config (tsdown is pointed at `tsconfig.lib.json`). Fetches use `redirect: "manual"`, never `"error"` (Cloudflare Workers rejects it).

## Commands

- `pnpm check` (root): format check, lint, then every package's `check` (typecheck, tests, and for oauth and password the workerd edge test). Run before finishing a change.
- `pnpm format` and `pnpm lint:fix` (root): apply formatting and the blank-line rule.
- `pnpm --filter <name> <script>`: run one package's script, e.g. `pnpm --filter @tbdhdev/auth-oauth test`.
- Release: push a `<folder>@<version>` tag, e.g. `oauth@0.2.0` publishes `@tbdhdev/auth-oauth`.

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
