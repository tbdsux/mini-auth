# express-password

[@tbdhdev/auth-password](../../packages/password) in an Express app: email and password sign-up and sign-in. [@tbdhdev/auth-session](../../packages/session) keeps you signed in.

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

1. Sign up with any email and a password of 8 or more characters.
2. Sign out, then sign in with the same details.
3. Try a wrong password, then an email that doesn't exist: both give the same error and take the same time, so attackers can't tell which accounts exist.

Accounts are kept in memory, so they are gone after a restart.

## Environment

| Variable         | Purpose                                                                                                                                      |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `SESSION_SECRET` | Encrypts the session cookie; 32+ characters (`openssl rand -base64 32`). If empty, a random one is made on each start, signing everyone out. |

## Where to look

- [src/server.ts](src/server.ts): `hash` on sign-up; `verify` on sign-in, checked against a dummy hash when the email is unknown; `needsRehash` to upgrade old hashes after a successful sign-in.
