# hono-oidc-provider

[@tbdhdev/auth-oidc-provider](../../packages/oidc-provider) in a Hono app: your own OpenID Connect provider ("Sign in with Acme"). The same app includes a demo client, built with [@tbdhdev/auth-oauth](../../packages/oauth), that signs in against it, so the whole flow runs in one process.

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

1. Click "Sign in to the demo app". The demo client redirects to the provider's `/authorize`.
2. You aren't signed in to the provider, so it sends you to its login page. Pick Alice or Bob (demo users, no password).
3. The provider redirects back with a code, and the demo client exchanges it and shows the verified id_token claims.

Click the link again: you're still signed in to the provider, so it skips the login page.

The discovery document is at http://localhost:3000/oidc/.well-known/openid-configuration. Any OpenID Connect client can use `http://localhost:3000/oidc` as its issuer.

## Routes

| Route                     | Part                                                                                            |
| ------------------------- | ----------------------------------------------------------------------------------------------- |
| `/oidc/*`                 | The provider: discovery, `/authorize`, `/token`, `/revoke`, `/introspect`, `/jwks`, `/userinfo` |
| `/login`                  | The provider's login page                                                                       |
| `/demo`, `/demo/callback` | The demo client (`client_id` `demo`)                                                            |

## Environment

| Variable         | Purpose                                                                                                                                |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `SESSION_SECRET` | Encrypts the provider's login cookie and the demo client's state cookie; 32+ characters. If empty, a random one is made on each start. |

## Where to look

- [src/server.ts](src/server.ts): the `OidcProvider` with an in-memory store, the `authenticate` hook that sends signed-out users to `/login`, the `claims` per scope, and the demo `OAuth2Client`.

The users, the client secret, the in-memory store and the signing key generated on each start are all marked `shortcut:` in the code: replace them with real accounts, a database with atomic deletes, and a stored key.
