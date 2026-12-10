# hono-identity-provider

Several libraries working together in one Hono app: an identity provider with real accounts, a website that signs in through it, and a command-line app that signs in with the device flow.

| Part                    | Libraries                                                                                                                                                                         |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Accounts and sign-in    | [@tbdhdev/auth-password](../../packages/password), [@tbdhdev/auth-otp](../../packages/otp) (two-step sign-in), [@tbdhdev/auth-rate-limit](../../packages/rate-limit) (on guesses) |
| Forms                   | [@tbdhdev/auth-csrf](../../packages/csrf): only same-origin posts change anything                                                                                                 |
| Signed-in state         | [@tbdhdev/auth-session](../../packages/session): the provider's cookie and the demo app's                                                                                         |
| OpenID Connect provider | [@tbdhdev/auth-oidc-provider](../../packages/oidc-provider): PAR, device flow, RP-initiated logout, DPoP                                                                          |
| Demo website and CLI    | [@tbdhdev/auth-oauth](../../packages/oauth): `par: true`, `logoutUrl`, `deviceAuthorization` / `pollDeviceToken`, `createDPoP`                                                    |

For each library on its own, see the single-library examples next to this one.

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

1. **Create an account.** Click "create an account". Passwords are hashed with PBKDF2.
2. **Turn on two-step sign-in.** The account page shows a key: add it to an authenticator app, then enter the code it shows.
3. **Sign in to the demo app.** Go home, sign out of the identity provider, then click "Sign in to the demo app". The demo app pushes its request first (PAR), so the browser's URL only carries `client_id` and `request_uri`. Sign in with your password, then a code. A wrong password shows how many tries are left; the sixth try in 15 minutes gets a 429.
4. **Sign out everywhere.** The demo app ends its session, then sends you to the provider's `/logout` with the id_token as a hint. The provider ends its own session and sends you back home.
5. **Sign in a CLI.** In another terminal, in this folder:

   ```sh
   pnpm cli
   ```

   It prints a code and a URL. Open it, sign in if asked, check the code and approve. The CLI then prints who signed in and calls `/userinfo` with its token. The token is bound to a key that only that CLI process holds (DPoP), so a copy of it is useless anywhere else.

## Routes

| Route                                          | Part                                                                                                        |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `/oidc/*`                                      | The provider: discovery, `/authorize`, `/par`, `/token`, `/device_authorization`, `/introspect`, `/logout`… |
| `/signup`, `/login`, `/login/totp`, `/signout` | The provider's own accounts                                                                                 |
| `/account`                                     | Turning on two-step sign-in                                                                                 |
| `/device`                                      | The device flow's verification page                                                                         |
| `/demo`, `/demo/callback`, `/demo/logout`      | The demo website (`client_id` `demo`)                                                                       |
| `src/cli.ts`                                   | The CLI (`client_id` `cli`, public, device flow only)                                                       |

## Environment

| Variable         | Purpose                                                                                                        |
| ---------------- | -------------------------------------------------------------------------------------------------------------- |
| `SESSION_SECRET` | Encrypts every cookie; 32+ characters. If empty, a random one is made on each start, which signs everyone out. |

## Where to look

- [src/server.ts](src/server.ts):
  - `POST /login` counts each try before checking the password, compares against a dummy hash for unknown emails so both answers take as long, and rehashes old hashes.
  - `POST /login/totp` refuses a code whose step was already used.
  - The `logout` hook signs out without asking only when the id_token hint names the signed-in user; otherwise it asks first.
  - `GET /device` limits code lookups per user, since user codes are short enough to guess.
- [src/cli.ts](src/cli.ts): the device flow and DPoP from the client's side.

The in-memory storage, the client secret, the signing key generated on each start, and the Tailwind CDN build are all marked `shortcut:` in the code. Recovery codes for lost authenticators are left out here; [tanstack-start-otp](../tanstack-start-otp) shows them.
