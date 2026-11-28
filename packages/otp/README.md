# @tbdhdev/auth-otp

Zero-dependency one-time passwords for Node 24+ and edge runtimes: HOTP (RFC 4226), TOTP (RFC 6238), `otpauth://` URIs and recovery codes. Built only on Web Crypto, so the same build runs on Node, Deno, Bun, Cloudflare Workers and Vercel Edge.

## Two-factor setup

```ts
import { generateSecret, otpauthUri, verifyTotp } from "@tbdhdev/auth-otp";

// 1. Enrol: make a secret, show it as a QR code, and keep it server-side for this user.
const secret = generateSecret(); // base32, 160 bits
const uri = otpauthUri({ secret, issuer: "Acme", account: "ada@example.com" });
// render `uri` as a QR code with any QR library

// 2. Sign in: check the code the user typed.
const step = await verifyTotp(code, secret); // accepts the current 30s step and one either side

if (step === null || step <= user.lastTotpStep) throw new Error("invalid code");

user.lastTotpStep = step; // remember it so the same code cannot be used twice
```

Most authenticator apps support only the defaults (SHA-1, 6 digits, 30 seconds); change them only if you control the app.

## API

- `generateSecret(bytes = 20): string`: a random base32 secret from `crypto.getRandomValues`.
- `base32Encode(bytes): string` and `base32Decode(string): Uint8Array`: RFC 4648, no padding on output. Decoding is case-insensitive, ignores trailing `=` and throws on other characters.
- `hotp(secret, counter, { algorithm, digits })`: the HOTP code for `counter`.
- `totp(secret, { algorithm, digits, period, time })`: the TOTP code for `time` (milliseconds, default `Date.now()`).
- `verifyTotp(code, secret, { window, algorithm, digits, period, time })`: compares `code` in constant time against the current step and `window` (default 1, a non-negative integer) steps either side. Returns the matched time step, or `null`. Reject any step not greater than the last one you accepted, to stop replays.
- `otpauthUri({ secret, issuer, account, algorithm, digits, period })`: an `otpauth://totp/Issuer:account?...` URI for a QR code.
- `generateRecoveryCodes(count = 10): string[]`: random codes like `7k2mq-x9d4f` (50 bits each, no `i`, `l`, `o` or `u`).

Options: `algorithm` is `"SHA-1"` (default), `"SHA-256"` or `"SHA-512"`; `digits` defaults to 6 and must be an integer from 6 to 10 (RFC 4226), or it throws; `period` defaults to 30 seconds and must be a positive number, or it throws.

## Storing secrets and recovery codes

The library stores nothing. Keep TOTP secrets server-side and encrypted at rest: they must stay readable to verify codes. Treat recovery codes like passwords: show them to the user once, store only a hash of each (for example with a password hash), and delete a code once it has been used. Rate-limit verification attempts; a 6-digit code falls to brute force otherwise.
