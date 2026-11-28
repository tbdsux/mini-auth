# tanstack-start-passkey

[@tbdhdev/auth-passkey](../../packages/passkey) in a TanStack Start app: create a passkey, then sign in with it, without a username. [@tbdhdev/auth-session](../../packages/session) keeps you signed in.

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

Open http://localhost:3000, not `127.0.0.1`: a passkey only works on the host name it was made for.

## Try it

1. Enter a name and click "Create a passkey". Your browser asks where to save it (Touch ID, Windows Hello, a phone, a security key or a password manager).
2. You're signed in. Sign out.
3. Click "Sign in with a passkey" and pick the passkey you just made.

Passkeys are kept in memory on the server. After a restart the server has forgotten them, so delete the old `localhost` passkey from your password manager and make a new one.

## Environment

| Variable         | Purpose                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------ |
| `ORIGIN`         | The exact origin in the address bar, default `http://localhost:3000`. Its host name is the passkey's `rpId`. |
| `SESSION_SECRET` | Encrypts the session and challenge cookies; 32+ characters. If empty, a random one is made on each start.    |

## Where to look

- [src/routes/index.tsx](src/routes/index.tsx): server functions for `registrationOptions` / `verifyRegistration` and `authenticationOptions` / `verifyAuthentication`, and the browser calls to `navigator.credentials`.
- [src/auth.server.ts](src/auth.server.ts): the passkey store and cookie helpers (server only).
