# @tbdhdev/auth-password

Zero-dependency password hashing for Node 24+ and edge runtimes, built only on Web Crypto (`crypto.subtle`) PBKDF2, plus a check against passwords leaked in data breaches.

## Why PBKDF2

Web Crypto has no argon2, scrypt or bcrypt, so PBKDF2 is the only password hash that runs everywhere without native code or WebAssembly. It is weaker than those memory-hard functions against GPU attackers. If your app only runs on Node, `node:crypto`'s `scrypt` (or argon2 from a package) is the stronger choice.

## Usage

```ts
import { hash, needsRehash, verify } from "@tbdhdev/auth-password";

const stored = await hash(password);
// "$pbkdf2-sha512$i=100000$<salt>$<key>"

if (await verify(password, stored)) {
  // Upgrade old hashes once the user has proven the password.
  if (needsRehash(stored)) await saveHash(await hash(password));
}
```

With Better Auth's schema, the hash goes in the user's `account` row for email and password sign-in: `{ id, userId, providerId: "credential", accountId: userId, password: stored, createdAt, updatedAt }`. Better Auth's own hashes there are scrypt, which this library can't verify: a user moving over from Better Auth needs a password reset, or a scrypt check in your sign-in that rehashes with `hash` on success.

### `hash(password, options?)`

Returns a self-describing string, `$pbkdf2-<sha256|sha512>$i=<iterations>$<salt>$<key>`, with a random 16-byte salt. Salt and key are unpadded base64, as in the PHC string format. The key is as long as the digest: 32 bytes for SHA-256 and 64 bytes for SHA-512.

- `iterations`: default `100000`. Throws if it isn't an integer from 1 to 2^32 - 1 (Web Crypto's limit).
- `hash`: `"SHA-256"` or `"SHA-512"` (default). Anything else throws.

### `verify(password, stored)`

Returns `true` when the password matches. The comparison is constant-time. A malformed or unknown string (wrong prefix, bad base64, wrong key length, a salt shorter than 16 bytes, more than 2^32 - 1 iterations) returns `false` instead of throwing. Errors from Web Crypto itself still throw. For example, Cloudflare Workers throws when a stored string has more than 100,000 iterations.

Cap the password length (say, 256 characters) before calling `hash` or `verify`: NFKC normalization and PBKDF2 cost grows with it, so an unbounded password is a cheap way to burn server CPU.

### `needsRehash(stored, options?)`

Returns `true` when `stored` was hashed with a different iteration count or hash than `options` (same defaults as `hash`), or is malformed. Call it after a successful `verify` and store a fresh `hash` when it is `true`. This is how you raise iterations later, or change the hash, without forcing password resets.

### `isPwned(password, options?)`

Returns `true` when the password is in [Have I Been Pwned](https://haveibeenpwned.com/Passwords)'s Pwned Passwords breach corpus. NIST SP 800-63B says to refuse such passwords, so call it when a password is set or changed (not on every login):

```ts
import { isPwned } from "@tbdhdev/auth-password";

if (await isPwned(password)) return error("This password appeared in a data breach. Choose another one.");
```

The password never leaves your server: only the first 5 hex characters of its SHA-1 are sent (the k-anonymity range API), with `Add-Padding` so the response size doesn't hint at them either. The password is checked as typed, without the NFKC normalization `hash` applies, because the corpus holds passwords as they leaked.

It throws when the API can't be reached or answers with an error (including a redirect, which is never followed). Catch it and decide whether to let the password through (fail open) or refuse it. There is no timeout by default; pass `fetch` to add one:

```ts
await isPwned(password, { fetch: (url, init) => fetch(url, { ...init, signal: AbortSignal.timeout(2000) }) });
```

## Unicode normalization

Passwords are normalized with NFKC before hashing. The same password typed as `é` (one code point) or `e` plus a combining accent, or with fullwidth letters from some keyboards, then gives the same hash. This follows NIST SP 800-63B. A hash made by another PBKDF2 library from unnormalized UTF-8 only verifies here if the password is already in NFKC form, which is true for plain ASCII passwords.

## Iterations and Cloudflare Workers

OWASP recommends 600,000 iterations for PBKDF2-HMAC-SHA256 and 210,000 for PBKDF2-HMAC-SHA512. Cloudflare Workers refuses more than 100,000 iterations in production (`NotSupportedError`). Local workerd and Miniflare don't enforce that limit, so a local test can pass with counts that fail once deployed.

The default is therefore 100,000 iterations with SHA-512, the highest setting that runs everywhere. SHA-512 is the default because, at the same count, it costs GPU attackers more than SHA-256 does. That puts the default at about half of OWASP's SHA-512 figure. If you never deploy to Workers, pass a higher count, for example `{ iterations: 210_000 }`. `needsRehash` then upgrades existing hashes as users sign in. Hashes with more than 100,000 iterations can't be verified on Workers. Moving such an app to Workers would mean rehashing downward on another runtime first.

Every `pnpm check` hashes and verifies a password inside workerd with the default settings.

## Runtimes

The same build runs on Node 24+, Deno, Bun, browsers and edge runtimes such as Cloudflare Workers and Vercel Edge: the library uses only web-standard APIs, and the build is platform-neutral ES2022.
