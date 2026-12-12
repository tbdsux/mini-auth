# @tbdhdev/auth-magic-link

Zero-dependency single-use, expiring login tokens for magic links and email codes, for Node 24+ and edge runtimes. Built only on Web Crypto.

The library stores nothing. It gives you a row for [Better Auth's `verification` table](https://www.better-auth.com/docs/concepts/database) (`id`, `identifier`, `value`, `expiresAt`, `createdAt`, `updatedAt`) to insert as is, with Drizzle or Prisma. The row holds only the **hash** of the token or code, never the secret itself. **Delete the row when it is used**: that delete is what makes a token single-use. `verifyToken` and `verifyCode` only check the hash and the expiry, so a row you keep can be verified again.

## Install

```sh
npm install @tbdhdev/auth-magic-link
```

The examples below use Drizzle and Better Auth's schema:

```ts
import { and, eq } from "drizzle-orm";
import { verification } from "./schema"; // Better Auth's verification table
```

## Magic link

```ts
import { buildLink, createToken, tokenIdentifier, verifyToken } from "@tbdhdev/auth-magic-link";

// 1. Create a token and insert its row. ttl is in seconds; value is what the link proves.
const { token, verification: row } = await createToken({ ttl: 15 * 60, value: email });

await db.insert(verification).values(row);

// 2. Email the link. Only the email holds the token.
const link = buildLink("https://app.example.com/login", token); // https://app.example.com/login?token=...

await sendEmail(email, `Sign in: ${link}`);

// 3. When the user comes back, delete the row, then verify what the delete returned before signing them in.
const fromLink = new URL(request.url).searchParams.get("token") ?? "";

// The delete must report the row it removed: if none, the link is unknown or a concurrent request used it first.
const [used] = await db
  .delete(verification)
  .where(eq(verification.identifier, await tokenIdentifier(fromLink)))
  .returning();

if (!used || !(await verifyToken(fromLink, used))) return new Response("Link invalid or expired", { status: 400 });

await signIn(used.value);
```

Email scanners and link previewers open links before the user does. If the login GET uses up the token, the user's own click fails. Have the link open a page with a "Sign in" button that POSTs the token, and delete and verify it there.

With Prisma, `deleteMany` returns only a count: find the row by `identifier`, then `deleteMany({ where: { id: row.id } })`, and go on only if the count is 1.

## Email code

For a code the user types in, such as `482913`. Its row is found by `key` (the email, say) and the code's hash:

```ts
import { codeLookup, createCode, verifyCode } from "@tbdhdev/auth-magic-link";
import { memoryStore, rateLimit } from "@tbdhdev/auth-rate-limit";

// 5 checks per email per 10 minutes. With more than one instance, use a shared store.
const attempts = rateLimit({ limit: 5, window: 10 * 60, store: memoryStore() });

const { code, verification: row } = await createCode({ ttl: 10 * 60, key: email }); // digits: 6 by default, 4 to 12

// A new code replaces any earlier one for this email.
await db.delete(verification).where(eq(verification.identifier, row.identifier));
await db.insert(verification).values(row);
await sendEmail(email, `Your code is ${code}`);

// Later, with the code the user typed. Count the check first, so guesses stay limited even when they race.
const limit = await attempts.consume(`login-code:${email}`);

if (!limit.allowed) {
  return new Response("Too many attempts", { status: 429, headers: { "retry-after": String(limit.retryAfter) } });
}

const { identifier, value } = await codeLookup(email, typed.trim());
const [used] = await db
  .delete(verification)
  .where(and(eq(verification.identifier, identifier), eq(verification.value, value)))
  .returning();

if (!used || !(await verifyCode(typed.trim(), used))) return new Response("Wrong or expired code", { status: 400 });

await signIn(email);
```

**Short codes need attempt limiting by you.** A 6-digit code has a million values; without a limit, it can be guessed. The `verification` table has no attempts column, so count checks with [@tbdhdev/auth-rate-limit](../rate-limit) keyed by the code's key, as above, and add a looser limit per IP. The count belongs to the key, not the code, so requesting a new code does not reset it. For the same reason, a code's hash is easy to reverse if your database leaks, so keep the ttl short. Digits are drawn with rejection sampling, so every digit is equally likely.

Rows that are never used stay until you delete them: now and then, delete those whose `expiresAt` has passed.

## API

- `createToken({ ttl, value })` → `{ token, verification }`: `token` is 32 random bytes, base64url. `verification` is a row with `identifier` `magic-link:` plus the token's SHA-256 (base64url) and your `value`. `ttl` is in seconds.
- `tokenIdentifier(token)` → `Promise<string>`: the `identifier` of `token`'s row, to find or delete it by.
- `createCode({ ttl, key, digits = 6 })` → `{ code, verification }`: a row with `identifier` `login-code:` plus `key`, and the code's SHA-256 (base64url) as `value`.
- `codeLookup(key, code)` → `Promise<{ identifier, value }>`: what to match to delete the row of `code`.
- `verifyToken(token, verification, { now? })` / `verifyCode(code, verification, { now? })` → `Promise<boolean>`: false when the hash does not match the row's `identifier` (tokens) or `value` (codes), compared in constant time, or when `now` (default: the current time) is at or past `expiresAt`. An invalid `expiresAt` counts as expired.
- `buildLink(baseUrl, token, params?)` → string: `baseUrl` with `params` and `token` set in its query. `token` always wins over a `token` key in `params`.

Every row has `id: crypto.randomUUID()`, and `createdAt` and `updatedAt` set to the time it was made. `expiresAt` is a `Date`. `verifyToken` and `verifyCode` also take it as an ISO string or milliseconds, so a row read back from a JSON store (Redis, KV) works as it is.
