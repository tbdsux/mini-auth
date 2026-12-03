# hono-csrf

[@tbdhdev/auth-csrf](../../packages/csrf) in a Hono app: a settings page whose form changes the account's email, and an "attacker" page on another origin whose form tries to do the same. One middleware lets the first through and answers the second with 403.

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

This serves the app on http://localhost:3000 and the attacker's page on http://localhost:3001.

## Try it

1. Open http://localhost:3000 and change the email. Your browser sends `Sec-Fetch-Site: same-origin`, so it goes through.
2. Follow the link to the attacker's page and press "Claim it". Its form posts to http://localhost:3000/email, and the browser marks the request `same-site`: another port is another origin, but the same site. The app answers 403 and the email stays as it was.

Step 2 is exactly the case `SameSite=Lax` cookies don't cover: had the app a session cookie, the browser would have sent it along.

From a terminal, requests without browser headers pass, and spoofed ones don't:

```sh
curl -i -X POST localhost:3000/email -d email=curl@example.com                                  # 303: not a browser
curl -i -X POST localhost:3000/email -H 'sec-fetch-site: cross-site' -d email=curl@example.com  # 403
curl -i -X POST localhost:3000/email -H 'origin: http://localhost:3001' -d email=curl@example.com # 403
```

## Where to look

- [src/server.ts](src/server.ts): the `verifyOrigin` middleware in front of every route, and the second Hono app that plays the attacker.

The single in-memory account with no sign-in is marked `shortcut:` in the code: a real app reads the user from its session cookie.
