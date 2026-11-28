# tanstack-start-otp

[@tbdhdev/auth-otp](../../packages/otp) in a TanStack Start app: set up an authenticator app with a QR code, sign in with its 6-digit codes, and fall back to recovery codes. [@tbdhdev/auth-password](../../packages/password) hashes the recovery codes and [@tbdhdev/auth-session](../../packages/session) keeps you signed in.

## Run

Once, from the repo root:

```sh
pnpm install
pnpm build
```

Then, in this folder:

```sh
cp .env.example .env
pnpm dev
```

Open http://localhost:3000.

## Try it

1. Under "Create an account", enter a name and click "Set up an authenticator".
2. Scan the QR code with an authenticator app (Google Authenticator, 1Password, Authy...), or type in the secret shown.
3. Enter the app's current 6-digit code. Save the recovery codes it shows: they are shown only once.
4. Sign out, then sign in with your name and a new code.
5. Sign out again and sign in with a recovery code instead. Each recovery code works once.

A code you've already used is refused, so a stolen code can't be replayed. After 5 wrong attempts in a row the account is locked; a real app would use a time-window rate limit instead (see the `shortcut:` comment). Accounts are kept in memory, so they're gone after a restart.

## Environment

| Variable         | Purpose                                                                                               |
| ---------------- | ----------------------------------------------------------------------------------------------------- |
| `SESSION_SECRET` | Encrypts the session and setup cookies; 32+ characters. If empty, a random one is made on each start. |

## Where to look

- [src/routes/index.tsx](src/routes/index.tsx): `generateSecret` and `otpauthUri` for setup, `verifyTotp` with the last accepted step to stop replays, and `generateRecoveryCodes` stored as `@tbdhdev/auth-password` hashes.
- [src/auth.server.ts](src/auth.server.ts): the user store and cookie helpers (server only).
