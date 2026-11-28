# @tbdhdev/auth-magic-link

Zero-dependency single-use, expiring login tokens for magic links and email codes, for Node 24+ and edge runtimes. Built only on Web Crypto.

The library stores nothing. You store the **hash** it gives you (never the token or code itself) with the expiry, and **delete the record when it is used**. That delete is what makes a token single-use: `verifyToken` and `verifyCode` only check the hash and the expiry, so a record you keep can be verified again.

## Magic link

```ts
import { buildLink, createToken, verifyToken } from "@tbdhdev/auth-magic-link";

// 1. Create a token and store its hash under a random id. ttl is in seconds.
const { token, tokenHash, expiresAt } = await createToken({ ttl: 15 * 60 });
const id = crypto.randomUUID();

await db.loginTokens.insert({ id, tokenHash, email, expiresAt });

// 2. Email the link. Only the email holds the token.
const link = buildLink("https://app.example.com/login", token, { id }); // https://app.example.com/login?id=...&token=...

await sendEmail(email, `Sign in: ${link}`);

// 3. When the user comes back, verify, then delete the record before signing them in.
const query = new URL(request.url).searchParams;
const record = await db.loginTokens.find({ id: query.get("id") });

if (!record || !(await verifyToken(query.get("token") ?? "", record))) {
  return new Response("Link invalid or expired", { status: 400 });
}

// The delete must report whether it removed a row: if not, a concurrent request used the token first.
if (!(await db.loginTokens.delete({ id: record.id }))) return new Response("Link already used", { status: 400 });

await signIn(record.email);
```

Email scanners and link previewers open links before the user does. If the login GET uses up the token, the user's own click fails. Have the link open a page with a "Sign in" button that POSTs the token, and verify and delete it there.

## Email code

For a code the user types in, such as `482913`:

```ts
import { createCode, verifyCode } from "@tbdhdev/auth-magic-link";

const { code, codeHash, expiresAt } = await createCode({ ttl: 10 * 60 }); // digits: 6 by default, 4 to 12

await db.loginCodes.upsert({ email, codeHash, expiresAt, attempts: 0 });
await sendEmail(email, `Your code is ${code}`);

// Later, with the code the user typed:
const record = await db.loginCodes.find({ email });

if (!record || record.attempts >= 5) return new Response("Request a new code", { status: 400 });

await db.loginCodes.update({ email }, { attempts: record.attempts + 1 });

if (!(await verifyCode(typed.trim(), record))) return new Response("Wrong or expired code", { status: 400 });

if (!(await db.loginCodes.delete({ email, codeHash: record.codeHash })))
  return new Response("Code already used", { status: 400 });

await signIn(email);
```

**Short codes need attempt limiting by you.** A 6-digit code has a million values; without a limit, it can be guessed. Count failed attempts per record (and per IP or account), and delete the record after a few. For the same reason, a code's hash is easy to reverse if your database leaks, so keep the ttl short. Digits are drawn with rejection sampling, so every digit is equally likely.

## API

- `createToken({ ttl })` → `{ token, tokenHash, expiresAt }`: 32 random bytes, base64url. `tokenHash` is its SHA-256, base64url. `ttl` is in seconds.
- `createCode({ ttl, digits = 6 })` → `{ code, codeHash, expiresAt }`.
- `verifyToken(token, { tokenHash, expiresAt, now? })` / `verifyCode(code, { codeHash, expiresAt, now? })` → `Promise<boolean>`: false when the hash does not match (compared in constant time) or when `now` (default: the current time) is at or past `expiresAt`. An invalid `expiresAt` counts as expired.
- `buildLink(baseUrl, token, params?)` → string: `baseUrl` with `params` and `token` set in its query. `token` always wins over a `token` key in `params`.

`expiresAt` is a `Date`; if your store gives back a string or number, pass `new Date(value)`.
