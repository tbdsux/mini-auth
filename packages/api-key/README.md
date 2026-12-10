# @tbdhdev/auth-api-key

Zero-dependency API keys for Node 24+ and edge runtimes: prefixed, checksummed, and stored only as SHA-256 hashes. Built only on Web Crypto.

A key looks like `sk_live_4fNq…e8Kq0zT1R2`:

- **A prefix you choose**, such as `sk_live` or `acme_sk_test`, says what the key is for. It lets users tell keys apart, and lets secret scanners (GitHub's, for one) spot a leaked key.
- **43 random base62 characters** (about 256 bits), drawn without modulo bias. No `-` or `_`, so a double-click selects the whole key.
- **A 6-character CRC32 checksum**, like GitHub's tokens. `isApiKey` turns away typos, truncated pastes and keys from other services without a database lookup.

The library stores nothing. You store the key's **hash** (never the key itself) in your own table, with whatever else a key needs: its owner, a name, scopes, an expiry. Show the key to the user **once**, when it is created.

## Usage

### Create a key

```ts
import { generateApiKey } from "@tbdhdev/auth-api-key";

const { key, hash, hint } = await generateApiKey({ prefix: "sk_live" });

await db.apiKeys.insert({ id: crypto.randomUUID(), userId, name, hash, hint, createdAt: new Date() });

// Show `key` now, once. Only its hash is kept, so it can't be shown again.
```

`prefix` starts with a letter and holds letters, digits and `_`, but doesn't end with `_`; anything else throws.

### List keys

`hint` is the prefix and the key's last 4 characters, e.g. `sk_live_…T1R2`. Store it next to the hash and show it in the list of a user's keys, so they can tell which one to revoke.

### Verify a request

```ts
import { hashApiKey, isApiKey } from "@tbdhdev/auth-api-key";

const key = request.headers.get("authorization")?.match(/^Bearer (.+)$/)?.[1];

// Format, prefix and checksum: no database hit for malformed keys.
if (!key || !isApiKey(key, { prefix: "sk_live" })) return new Response("Invalid API key", { status: 401 });

const record = await db.apiKeys.findByHash(await hashApiKey(key));

if (!record) return new Response("Invalid API key", { status: 401 });

// record.userId made this request.
```

Index the hash column: every request looks a key up by it.

### Revoke a key

Delete its row. The next request with that key finds no record and gets 401.

## API

- `generateApiKey({ prefix })` → `Promise<{ key, hash, hint }>`: `key` is `<prefix>_<43 base62><6 base62 checksum>`. `hash` is `hashApiKey(key)`.
- `hashApiKey(key)` → `Promise<string>`: SHA-256 of the key, base64url (43 characters).
- `isApiKey(key, { prefix? })` → `boolean`: true when `key` has the format above and its checksum matches. Without `prefix`, any valid prefix passes; with it, the key's prefix must be exactly `prefix`. It says nothing about whether the key exists or was revoked: that's the database lookup.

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
