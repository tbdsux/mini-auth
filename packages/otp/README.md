# @tbdhdev/auth-otp

Zero-dependency one-time passwords for Node 24+ and edge runtimes: HOTP (RFC 4226), TOTP (RFC 6238), `otpauth://` URIs and recovery codes. Built only on Web Crypto, so the same build runs on Node, Deno, Bun, Cloudflare Workers and Vercel Edge.

The library stores nothing. Its values fit [Better Auth](https://www.better-auth.com)'s `twoFactor` table (its two-factor plugin's schema), which you write with Drizzle, Prisma or plain SQL.

## Install

```sh
npm install @tbdhdev/auth-otp
```

## Two-factor setup

The examples use Drizzle and Better Auth's tables: `twoFactor`, with `id`, `secret`, `backupCodes`, `userId`, `verified`, `failedVerificationCount` and `lockedUntil`, and `user.twoFactorEnabled`. Add one integer column to `twoFactor`, `lastStep` (Better Auth allows additional fields): it holds the last step `verifyTotp` accepted, so a used code is refused.

### Turn it on

```ts
import { generateRecoveryCodes, generateSecret, hashRecoveryCodes, otpauthUri } from "@tbdhdev/auth-otp";

const secret = generateSecret(); // base32, 160 bits
const codes = generateRecoveryCodes();

await db.insert(twoFactor).values({
  id: crypto.randomUUID(),
  userId,
  secret: await encrypt(secret), // with your own key: it must stay readable to check codes
  backupCodes: await hashRecoveryCodes(codes),
  verified: false,
});

const uri = otpauthUri({ secret, issuer: "Acme", account: "ada@example.com" });

// Render `uri` as a QR code with any QR library. Show `codes` now, once: only their hashes are kept.
```

Keep one row per user: delete an earlier unverified one first. The first good code turns it on.

### Check a code

At setup, and at sign-in for users with `twoFactorEnabled`:

```ts
import { verifyTotp } from "@tbdhdev/auth-otp";

const [row] = await db.select().from(twoFactor).where(eq(twoFactor.userId, userId));
// Accepts the current 30s step and one either side.
const step = row ? await verifyTotp(code, await decrypt(row.secret)) : null;

if (!row || step === null) throw new Error("Wrong code");

// Saved only if newer than the last accepted step, so a used code is refused, even when sent twice at once.
const updated = await db
  .update(twoFactor)
  .set({ lastStep: step, verified: true })
  .where(and(eq(twoFactor.id, row.id), or(isNull(twoFactor.lastStep), lt(twoFactor.lastStep, step))))
  .returning({ id: twoFactor.id });

if (updated.length === 0) throw new Error("Wrong code");

if (!row.verified) await db.update(user).set({ twoFactorEnabled: true }).where(eq(user.id, userId));
```

In SQL: `UPDATE twoFactor SET lastStep = $step, verified = true WHERE id = $id AND (lastStep IS NULL OR lastStep < $step)`, and go on only if it updated a row.

Rate-limit attempts: a 6-digit code falls to brute force otherwise. Count failures in `failedVerificationCount` and refuse codes until `lockedUntil`, or use [@tbdhdev/auth-rate-limit](../rate-limit).

Most authenticator apps support only the defaults (SHA-1, 6 digits, 30 seconds); change them only if you control the app.

### Use a recovery code

With `row` read as above:

```ts
import { redeemRecoveryCode } from "@tbdhdev/auth-otp";

const backupCodes = await redeemRecoveryCode(code, row.backupCodes); // the codes left, or null

if (backupCodes === null) throw new Error("Wrong code");

// Compare-and-swap: saved only if no other request changed backupCodes since `row` was read, so two uses of one
// code can't both sign in.
const updated = await db
  .update(twoFactor)
  .set({ backupCodes })
  .where(and(eq(twoFactor.id, row.id), eq(twoFactor.backupCodes, row.backupCodes)))
  .returning({ id: twoFactor.id });

if (updated.length === 0) throw new Error("Try again");
```

In SQL: `UPDATE twoFactor SET backupCodes = $new WHERE id = $id AND backupCodes = $old`, and sign in only if it updated a row.

Rate-limit these attempts too, before calling `redeemRecoveryCode`: each one checks the code against every stored hash, 100,000 PBKDF2 iterations apiece, so ten codes cost a million iterations of CPU time. On Cloudflare Workers that counts against the request's CPU limit.

## API

- `generateSecret(bytes = 20): string`: a random base32 secret from `crypto.getRandomValues`. `bytes` must be a positive integer, or it throws.
- `base32Encode(bytes): string` and `base32Decode(string): Uint8Array`: RFC 4648, no padding on output. Decoding is case-insensitive, ignores trailing `=` and throws on other characters.
- `hotp(secret, counter, { algorithm, digits })`: the HOTP code for `counter`.
- `totp(secret, { algorithm, digits, period, time })`: the TOTP code for `time` (milliseconds, default `Date.now()`).
- `verifyTotp(code, secret, { window, algorithm, digits, period, time })`: compares `code` in constant time against the current step and `window` (default 1, a non-negative integer) steps either side. Returns the matched time step, or `null`. Reject any step not greater than the last one you accepted, to stop replays.
- `otpauthUri({ secret, issuer, account, algorithm, digits, period })`: an `otpauth://totp/Issuer:account?...` URI for a QR code.
- `generateRecoveryCodes(count = 10): string[]`: random codes like `7k2mq-x9d4f` (50 bits each, no `i`, `l`, `o` or `u`).
- `hashRecoveryCodes(codes): Promise<string>`: the `backupCodes` value, a JSON array with a PBKDF2 hash of each code, trimmed and lowercased. The hashes are [@tbdhdev/auth-password](../password)'s, inlined at build time, so @tbdhdev/auth-otp still has no dependencies.
- `redeemRecoveryCode(code, backupCodes): Promise<string | null>`: checks `code` (trimmed, any case) against every hash in `backupCodes`. Returns the new `backupCodes` without it, or `null` when none matches or `backupCodes` is malformed.

Options: `algorithm` is `"SHA-1"` (default), `"SHA-256"` or `"SHA-512"`; `digits` defaults to 6 and must be an integer from 6 to 10 (RFC 4226), or it throws; `period` defaults to 30 seconds and must be a positive number, or it throws.

## Storing secrets and recovery codes

Keep TOTP secrets server-side and encrypted at rest with your own key (AES-GCM with Web Crypto, say): they must stay readable to check codes. Recovery codes are as strong as passwords, so `backupCodes` holds only their hashes; show the codes to the user once.

The table is Better Auth's, but the values are this library's: Better Auth's own plugin encrypts the secret and backup codes with its secret, so it can't read rows written here, and this library can't read its rows.
