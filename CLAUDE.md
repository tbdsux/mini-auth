# mini-oauth

Zero-dependency OAuth2 / OpenID Connect client for Node 24+ and edge runtimes. Dependencies are dev-only.

Library code (`src/`, except tests) must use only web-standard APIs: no `node:` imports, `Buffer` or `process`. `tsconfig.json` type-checks it without Node types to enforce this; tests use `tsconfig.test.json`. Fetches use `redirect: "manual"`, never `"error"` (Cloudflare Workers rejects it).

## Commands

- `pnpm check`: format check, lint, typecheck, tests, and the workerd edge test. Run before finishing a change.
- `pnpm format` and `pnpm lint:fix`: apply formatting and the blank-line rule.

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
