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
3. Sign out, then open the same link again: it's refused, because each email works once.

A wrong code gets an error; after 5 wrong codes, the code stops working. The link in the same email still works: its token is too long to guess, so only codes need an attempt limit. Links and codes expire after 10 minutes.

The link opens a page with a button rather than signing in straight away, so email scanners that open links can't use them up.

## Environment

| Variable         | Purpose                                                                                                          |
| ---------------- | ---------------------------------------------------------------------------------------------------------------- |
| `APP_URL`        | Base URL of the emailed link, default `http://localhost:3000`                                                    |
| `SESSION_SECRET` | Encrypts the session cookie; 32+ characters. If empty, a random one is made on each start, signing everyone out. |

## Where to look

- [app/actions.ts](app/actions.ts): `createToken` and `createCode` stored as hashes, `buildLink`, `verifyCode` with an attempt limit, `verifyToken`, and the delete that makes each email single-use.
- [app/verify/page.tsx](app/verify/page.tsx): the page the link opens.
