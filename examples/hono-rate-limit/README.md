# hono-rate-limit

[@tbdhdev/auth-rate-limit](../../packages/rate-limit) in a Hono app: a sign-in form for one demo account that allows 3 attempts per username per minute. Each wrong password shows the attempts left; once they run out the app answers 429 with `Retry-After`, and a successful sign-in resets the count.

## Run

Once, from the repo root:

```sh
pnpm install
pnpm build
```

Then, in this folder (no `.env` needed):

```sh
pnpm dev
```

Open http://localhost:3000.

## Try it

1. Sign in as `ada` with a wrong password, three times. Each answer says how many attempts are left.
2. Try again, even with the right password (`lovelace`): the app answers 429 and says how many seconds to wait. The attempt is counted before the password is checked, so a blocked attacker learns nothing from guessing right.
3. Wait out the minute (blocked attempts don't extend it) and sign in with `lovelace`. The count resets, so you get three fresh attempts.

From a terminal:

```sh
for i in 1 2 3 4; do curl -s -o /dev/null -w '%{http_code}\n' localhost:3000/login -d username=ada -d password=wrong; done # 401 401 401 429
curl -si localhost:3000/login -d username=ada -d password=lovelace | grep -i retry-after                                   # still blocked
curl -s -o /dev/null -w '%{http_code}\n' localhost:3000/login -d username=bob -d password=wrong                              # 401: another key
```

## Where to look

- [src/server.ts](src/server.ts): the `rateLimit` limiter, and the `/login` handler that calls `consume` before checking the password and `reset` after a successful sign-in.

The plain-text demo password and the in-memory store are marked `shortcut:` in the code: a real app stores a password hash, and with several instances uses a shared store such as Redis or SQL (see the [library's README](../../packages/rate-limit#storage)).
