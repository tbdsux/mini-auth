# nextjs-magic-link

[@tbdhdev/auth-magic-link](../../packages/magic-link) in a Next.js app: passwordless sign-in with an emailed link or a 6-digit code. [@tbdhdev/auth-session](../../packages/session) keeps you signed in.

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

1. Enter any email. Nothing is sent: the "email" is printed in the terminal running `pnpm dev`, with a sign-in link and a 6-digit code.
2. Either type the code on the page, or open the link and press "Sign in".
3. Sign out, then open the same link again: it's refused, because each link and each code works once.

A wrong code gets an error. After 5 tries in 10 minutes, codes for that email are refused until the 10 minutes are up, even a newly requested one. The link in the same email still works: its token is too long to guess, so only codes need an attempt limit. Links and codes expire after 10 minutes, and a new code replaces the previous one.

The link opens a page with a button rather than signing in straight away, so email scanners that open links can't use them up.

## Environment

| Variable         | Purpose                                                                                                          |
| ---------------- | ---------------------------------------------------------------------------------------------------------------- |
| `APP_URL`        | Base URL of the emailed link, default `http://localhost:3000`                                                    |
| `SESSION_SECRET` | Encrypts the session cookie; 32+ characters. If empty, a random one is made on each start, signing everyone out. |

## Where to look

- [app/actions.ts](app/actions.ts): `createToken` and `createCode` rows for a `verification` table, `buildLink`, `codeLookup` and `verifyCode` with an attempt limit per email, `tokenIdentifier` and `verifyToken`, and the delete that makes each link and code single-use.
- [lib/auth.ts](lib/auth.ts): the in-memory stand-ins for the `verification` table and the attempt limiter.
- [app/verify/page.tsx](app/verify/page.tsx): the page the link opens.
