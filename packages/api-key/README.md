# @tbdhdev/auth-api-key

Zero-dependency API keys for Node 24+ and edge runtimes: prefixed, checksummed, and stored only as SHA-256 hashes. Built only on Web Crypto.

A key looks like `sk_live_4fNq…e8Kq0zT1R2`:

- **A prefix you choose**, such as `sk_live` or `acme_sk_test`, says what the key is for. It lets users tell keys apart, and lets secret scanners (GitHub's, for one) spot a leaked key.
- **43 random base62 characters** (about 256 bits), drawn without modulo bias. No `-` or `_`, so a double-click selects the whole key.
- **A 6-character CRC32 checksum**, like GitHub's tokens. `isApiKey` turns away typos, truncated pastes and keys from other services without a database lookup.

The library stores nothing. It builds rows for [Better Auth](https://www.better-auth.com)'s `apikey` table (its API key plugin's schema) that you insert with Drizzle, Prisma or plain SQL. A row holds the key's **hash**, never the key itself, so show the key to the user **once**, when it is created.

## Install

```sh
npm install @tbdhdev/auth-api-key
```

## Usage

The examples use Drizzle and an `apikey` table with Better Auth's columns: `id`, `configId` (default `"default"`), `name`, `start`, `referenceId` (the owner), `prefix`, `key` (the hash), `enabled` (default `true`), `expiresAt`, `createdAt`, `updatedAt`, and rate-limit and refill columns with database defaults.

### Create a key

```ts
import { generateApiKey } from "@tbdhdev/auth-api-key";

const { key, apikey: row } = await generateApiKey({ prefix: "sk_live" });

await db.insert(apikey).values({ ...row, referenceId: userId, name });

// Show `key` now, once. Only its hash is kept, so it can't be shown again.
```

`row` holds `id` (`crypto.randomUUID()`), `key` (the hash), `prefix`, `start`, `createdAt` and `updatedAt`. Add what only you know: `referenceId` and `name`, and `expiresAt` for a key that expires.

`prefix` starts with a letter and holds letters, digits and `_`, but doesn't end with `_`; anything else throws.

### List keys

`start` is the prefix and the first 4 random characters, e.g. `sk_live_4fNq`. Show it in the list of a user's keys, so they can tell which one to revoke:

```ts
const keys = await db
  .select({ id: apikey.id, name: apikey.name, start: apikey.start, createdAt: apikey.createdAt })
  .from(apikey)
  .where(eq(apikey.referenceId, userId));
```

### Verify a request

```ts
import { hashApiKey, isApiKey } from "@tbdhdev/auth-api-key";

const key = request.headers.get("authorization")?.match(/^Bearer (.+)$/)?.[1];

// Format, prefix and checksum: no database hit for malformed keys.
if (!key || !isApiKey(key, { prefix: "sk_live" })) return new Response("Invalid API key", { status: 401 });

const [row] = await db
  .select()
  .from(apikey)
  .where(eq(apikey.key, await hashApiKey(key)));

if (!row || !row.enabled || (row.expiresAt && row.expiresAt <= new Date())) {
  return new Response("Invalid API key", { status: 401 });
}

// row.referenceId made this request.
```

Index the `key` column (Better Auth's schema does): every request looks a key up by it.

### Revoke a key

Delete its row, or set `enabled` to `false` to keep it for the record:

```ts
await db
  .update(apikey)
  .set({ enabled: false, updatedAt: new Date() })
  .where(and(eq(apikey.id, id), eq(apikey.referenceId, userId)));
```

The next request with that key finds no row, or a disabled one, and gets 401.

### Better Auth compatibility

`hashApiKey` is Better Auth's default key hasher: SHA-256, unpadded base64url. So the `key` column is compatible with it: it holds what Better Auth would store for the same key. The rate-limit, refill, `permissions` and `metadata` columns are left to their defaults; this library doesn't read them.

## API

- `generateApiKey({ prefix })` → `Promise<{ key, apikey }>`: `key` is `<prefix>_<43 base62><6 base62 checksum>`. `apikey` is `{ id, key, prefix, start, createdAt, updatedAt }`, a row for the `apikey` table, whose `key` is `hashApiKey(key)`.
- `hashApiKey(key)` → `Promise<string>`: SHA-256 of the key, unpadded base64url (43 characters).
- `isApiKey(key, { prefix? })` → `boolean`: true when `key` has the format above and its checksum matches. Without `prefix`, any valid prefix passes; with it, the key's prefix must be exactly `prefix`. It says nothing about whether the key exists, is enabled or has expired: that's the database lookup.

## Why SHA-256 and not a password hash

Password hashes (PBKDF2, scrypt, Argon2) are slow on purpose, because a password is guessable: slowing each guess down is what protects a leaked password table. A generated key has 256 random bits, so there is nothing to guess, and a fast hash of a leaked table is as safe as a slow one. SHA-256 also gives the same output for the same key every time, so the hash can be the lookup key itself: there is no salt to read first, and no constant-time compare to do, since an attacker who times the lookup learns about the hash, not the key.

## Development

```sh
pnpm install
pnpm check      # typecheck + test (format and lint run from the repo root)
pnpm test       # node --test, no test framework
pnpm build      # tsdown -> dist/
```

## License

[MIT](LICENSE)
