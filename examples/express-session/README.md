# express-session

[@tbdhdev/auth-session](../../packages/session) in an Express app: sign in with a name, count visits, sign out. The whole session lives in an encrypted cookie, with no session store.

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

1. Enter any name and sign in.
2. Reload a few times: the visit count goes up. It is stored only in the cookie, sealed again on each visit.
3. Sign out: the cookie is cleared.

## Environment

| Variable         | Purpose                                                                                                                              |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `SESSION_SECRET` | Encrypts the cookie; 32+ characters (`openssl rand -base64 32`). If empty, a random one is made on each start, signing everyone out. |

## Where to look

- [src/server.ts](src/server.ts): `createSession` once at startup; `session.get(req)` on each request, `session.commit(data)` to sign in and save the count, and `session.destroy()` to sign out, each sent as a `Set-Cookie` header.
