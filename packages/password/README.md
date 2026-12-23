# @tbdhdev/auth-password

Zero-dependency password hashing for Node 24+ and edge runtimes, with PBKDF2 or scrypt, plus a check against passwords leaked in data breaches.

- **One stored string** holds the algorithm, its settings, the salt and the key, so settings can change later without a migration.
- **`needsRehash`** upgrades old hashes as users sign in: more iterations, PBKDF2 to scrypt, a new pepper.
- **Safe defaults**: a random 16-byte salt, constant-time comparison, NFKC normalization and a 256-character cap.

The library stores nothing. You keep the string it returns, for example in the `password` column of [Better Auth](https://www.better-auth.com)'s `account` table.

## Install

```sh
npm install @tbdhdev/auth-password
```

## Usage

### Sign up

```ts
import { hash } from "@tbdhdev/auth-password";

if (password.length < 8) return error("Use at least 8 characters.");

const stored = await hash(password);
// "$pbkdf2-sha512$i=100000$<salt>$<key>"
```

Save `stored`. With Better Auth's schema it goes in the user's `account` row for email and password sign-in: `{ id, userId, providerId: "credential", accountId: userId, password: stored, createdAt, updatedAt }`.

`hash` throws for a password longer than 256 characters (see `maxLength` under [API](#api)), so turn those away with your own message first if you want a friendlier error.

### Sign in

```ts
import { hash, needsRehash, verify } from "@tbdhdev/auth-password";

// Once, at startup: something to check against when the email is unknown.
const dummy = await hash(crypto.randomUUID());

const account = await findAccount(email);
const ok = await verify(password, account?.password ?? dummy);

if (!account || !ok) return error("Wrong email or password.");

// Upgrade old hashes once the user has proven the password.
if (needsRehash(account.password)) await savePassword(account.id, await hash(password));
```

Checking a dummy hash makes an unknown email take as long as a wrong password, so response times don't reveal which emails have accounts.

### Change the settings

Keep your options in one place and pass them to both `hash` and `needsRehash`. Change them whenever you like: `verify` reads the settings from each stored string, so old hashes keep working, and each user moves to the new settings the next time they sign in.

```ts
const options = { algorithm: "scrypt" } as const;

const stored = await hash(password, options);
// "$scrypt$ln=14,r=8,p=5$<salt>$<key>"

if (needsRehash(account.password, options)) await savePassword(account.id, await hash(password, options));
```

See [PBKDF2 or scrypt](#pbkdf2-or-scrypt) for which to pick.

### Add a pepper

A pepper is a secret that lives on the server (an environment variable or a secret store), never in the database. With one, a stolen password table can't be brute-forced without also stealing the secret.

```ts
const pepper = { id: "1", secret: process.env.PASSWORD_PEPPER };

const stored = await hash(password, { pepper });
// "$pbkdf2-sha512$i=100000,k=1$<salt>$<key>"

await verify(password, stored, { pepper });
```

The `id` (1 to 16 letters or digits) is written into the hash, so `verify` knows which secret a hash needs. That makes two things work without password resets:

- **Adding a pepper to an existing table.** Hashes made without one still verify, and `needsRehash(stored, { pepper })` is `true` for them.
- **Rotating the secret.** Give the new secret a new `id` and pass both to `verify` until the old hashes are gone:

```ts
const current = { id: "2", secret: process.env.PASSWORD_PEPPER };
const previous = { id: "1", secret: process.env.PASSWORD_PEPPER_OLD };

if (await verify(password, stored, { pepper: [current, previous] })) {
  if (needsRehash(stored, { pepper: current }))
    await savePassword(account.id, await hash(password, { pepper: current }));
}
```

Losing a secret makes every hash made with it unverifiable: those users need a password reset. Users who never sign in again keep their old pepper, so keep it configured (or reset their passwords) before you delete it.

### Refuse breached passwords

`isPwned` tells you whether a password is in [Have I Been Pwned](https://haveibeenpwned.com/Passwords)'s Pwned Passwords breach corpus. NIST SP 800-63B says to refuse such passwords, so call it when a password is set or changed (not on every login):

```ts
import { isPwned } from "@tbdhdev/auth-password";

if (await isPwned(password)) return error("This password appeared in a data breach. Choose another one.");
```

The password never leaves your server: only the first 5 hex characters of its SHA-1 are sent (the k-anonymity range API), with `Add-Padding` so the response size doesn't hint at them either.

It throws when the API can't be reached or answers with an error (including a redirect, which is never followed). Catch it and decide whether to let the password through (fail open) or refuse it. There is no timeout by default; pass `fetch` to add one:

```ts
await isPwned(password, { fetch: (url, init) => fetch(url, { ...init, signal: AbortSignal.timeout(2000) }) });
```

### Verify hashes from another library

`hash` and `verify` only read and write this library's [stored format](#stored-format). For scrypt hashes stored in another layout, `scrypt` returns the raw key, so you parse and compare the stored value yourself.

For example, a sign-in that accepts Better Auth's scrypt hashes (`<salt hex>:<key hex>`) and moves the user to this library's format:

```ts
import { hash, scrypt } from "@tbdhdev/auth-password";

async function verifyBetterAuth(password: string, stored: string): Promise<boolean> {
  const [salt = "", expected = ""] = stored.split(":");

  // Better Auth passes the hex salt as text, and normalizes the password with NFKC.
  const key = await scrypt(password.normalize("NFKC"), new TextEncoder().encode(salt), {
    cost: 16384,
    blockSize: 16,
    parallelization: 1,
    keyLength: 64,
  });
  const actual = Array.from(key, (byte) => byte.toString(16).padStart(2, "0")).join("");

  // Constant-time comparison.
  let diff = actual.length ^ expected.length;

  for (let i = 0; i < actual.length; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);

  return diff === 0;
}

if (await verifyBetterAuth(password, account.password)) await savePassword(account.id, await hash(password));
```

PBKDF2 in another layout needs no helper: it is `crypto.subtle.deriveBits` directly.

## API

### `hash(password, options?): Promise<string>`

Hashes the password with a fresh random 16-byte salt and returns the [stored string](#stored-format). Throws on invalid options.

Options for every algorithm:

- `algorithm`: `"pbkdf2"` (default) or `"scrypt"`.
- `maxLength`: default `256`. A password with a longer `length` throws, and so does a `maxLength` that isn't a positive number. NFKC normalization and hashing cost grow with the length, so an unbounded password is a cheap way to burn server CPU.
- `pepper`: `{ id, secret }`, see [Add a pepper](#add-a-pepper). Throws unless `id` is 1 to 16 letters or digits and `secret` is a non-empty string.

Options for PBKDF2:

- `iterations`: default `100000`. Throws if it isn't an integer from 1 to 2^32 - 1 (Web Crypto's limit).
- `hash`: `"SHA-256"` or `"SHA-512"` (default). Anything else throws.

Options for scrypt:

- `cost`: N, a power of two. Default `16384`. Memory used is `128 * blockSize * cost` bytes.
- `blockSize`: r. Default `8`.
- `parallelization`: p. Default `5`. The work is repeated p times one after another, so it adds time but no memory.

The scrypt defaults are OWASP's setting with the least memory (16 MiB). It throws when `cost` isn't a power of two from 2 up, when `blockSize` or `parallelization` isn't an integer from 1 to 99, or when the memory would pass 1 GiB.

### `verify(password, stored, options?): Promise<boolean>`

Returns `true` when the password matches `stored`. The comparison is constant-time.

- `maxLength`: default `256`. A longer password returns `false` without being hashed. A value that isn't a positive number throws.
- `pepper`: one `{ id, secret }` or an array of them: the current pepper, and older ones while they are rotated out.

It returns `false`, instead of throwing, for a malformed or unknown string: wrong prefix, bad base64, wrong key length, a salt shorter than 16 bytes, more than 2^32 - 1 iterations, or scrypt settings `hash` would refuse.

It throws in two cases:

- `stored` was hashed with a pepper that `options.pepper` doesn't include. That is a missing secret on the server, not a wrong password.
- Web Crypto itself fails. For example, Cloudflare Workers throws when a stored string has more than 100,000 PBKDF2 iterations.

### `needsRehash(stored, options?): boolean`

Returns `true` when `stored` was hashed with a different algorithm, pepper or settings than `options`, or is malformed. It takes the same options and defaults as `hash`. Call it after a successful `verify` and save a fresh `hash` when it is `true`.

### `scrypt(password, salt, options?): Promise<Uint8Array>`

Returns the raw scrypt key, for [hashes from another library](#verify-hashes-from-another-library). It produces the same bytes as `node:crypto`'s `scrypt`.

- `salt`: any bytes, as a `Uint8Array`.
- `cost`, `blockSize`, `parallelization`: as for `hash`, with the same defaults and limits.
- `keyLength`: bytes of key to return. Default `32`.

Unlike `hash`, it uses the password as given: no NFKC normalization, no length cap and no pepper. Normalize the password yourself if the other library did.

### `isPwned(password, options?): Promise<boolean>`

Returns `true` when the password is in the Pwned Passwords corpus, see [Refuse breached passwords](#refuse-breached-passwords). Throws when the API fails.

- `fetch`: defaults to the global `fetch`. Pass your own to add a timeout.

The password is checked as typed, without the NFKC normalization `hash` applies, because the corpus holds passwords as they leaked.

### Constants and types

- Defaults: `DEFAULT_ITERATIONS`, `DEFAULT_HASH`, `DEFAULT_SCRYPT_COST`, `DEFAULT_SCRYPT_BLOCK_SIZE`, `DEFAULT_SCRYPT_PARALLELIZATION`, `DEFAULT_MAX_LENGTH`.
- Types: `HashOptions` (`Pbkdf2Options | ScryptOptions`), `VerifyOptions`, `Pepper`, `PwnedOptions`, `PasswordHashAlgorithm`.

## Stored format

The strings follow the PHC string format. Salt and key are unpadded base64.

- PBKDF2: `$pbkdf2-<sha256|sha512>$i=<iterations>$<salt>$<key>`. The key is as long as the digest: 32 bytes for SHA-256, 64 bytes for SHA-512.
- scrypt: `$scrypt$ln=<log2 cost>,r=<blockSize>,p=<parallelization>$<salt>$<key>`. The key is 32 bytes.
- With a pepper, `,k=<pepper id>` follows the settings: `$pbkdf2-sha512$i=100000,k=1$<salt>$<key>`.

A default PBKDF2 hash is 133 characters, and the longest string the library writes is under 160, so a 255-character column is enough.

## PBKDF2 or scrypt

- **PBKDF2** (the default) runs natively in Web Crypto (`crypto.subtle`), off the main thread. It is weaker against GPU attackers, because it needs almost no memory.
- **scrypt** is memory-hard, which is what makes GPU guessing expensive. Web Crypto has no scrypt, so this one is written in TypeScript (its PBKDF2 steps still use Web Crypto).

What scrypt costs with the default settings:

- About 0.4 seconds of CPU on the main thread per `hash` or `verify`. It pauses about every 10 ms so other requests and timers keep running.
- 16 MiB of memory per call. Because of the pauses, several calls can be in progress at once, each holding its 16 MiB.
- On Cloudflare Workers, a paid plan's CPU limit.

Pick scrypt when password cracking after a database leak is the threat you care most about and your server has the CPU to spare. Stay on PBKDF2 for the free Workers plan or a busy single-threaded server. Both can sit side by side in one table, so the choice isn't permanent.

## Unicode normalization

Passwords are normalized with NFKC before hashing. The same password typed as `é` (one code point) or `e` plus a combining accent, or with fullwidth letters from some keyboards, then gives the same hash. This follows NIST SP 800-63B. A hash made by another PBKDF2 library from unnormalized UTF-8 only verifies here if the password is already in NFKC form, which is true for plain ASCII passwords.

## Iterations and Cloudflare Workers

OWASP recommends 600,000 iterations for PBKDF2-HMAC-SHA256 and 210,000 for PBKDF2-HMAC-SHA512. Cloudflare Workers refuses more than 100,000 iterations in production (`NotSupportedError`). Local workerd and Miniflare don't enforce that limit, so a local test can pass with counts that fail once deployed.

The default is therefore 100,000 iterations with SHA-512, the highest setting that runs everywhere. SHA-512 is the default because, at the same count, it costs GPU attackers more than SHA-256 does. That puts the default at about half of OWASP's SHA-512 figure. If you never deploy to Workers, pass a higher count, for example `{ iterations: 210_000 }`. `needsRehash` then upgrades existing hashes as users sign in. Hashes with more than 100,000 iterations can't be verified on Workers. Moving such an app to Workers would mean rehashing downward on another runtime first.

Every `pnpm check` hashes and verifies a password inside workerd with the default settings, for PBKDF2 and for scrypt.

## Runtimes

The same build runs on Node 24+, Deno, Bun, browsers and edge runtimes such as Cloudflare Workers and Vercel Edge: the library uses only web-standard APIs, and the build is platform-neutral ES2022.
