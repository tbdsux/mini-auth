# nextjs-oauth

[@tbdhdev/auth-oauth](../../packages/oauth) in a Next.js app: "Sign in with GitHub". [@tbdhdev/auth-session](../../packages/session) keeps you signed in.

## Run

Once, from the repo root:

```sh
pnpm install
pnpm build
```

Create a GitHub OAuth app at https://github.com/settings/developers ("New OAuth app"):

- Homepage URL: `http://localhost:3000`
- Authorization callback URL: `http://localhost:3000/callback`

Then, in this folder, copy the env file and fill in the app's client ID and a new client secret:

```sh
cp .env.example .env
pnpm dev
```

Open http://localhost:3000.

## Try it

1. Click "Sign in with GitHub" and approve the app on GitHub.
2. You come back signed in, with your avatar and GitHub login.
3. Sign out.

If you deny access on GitHub, or the callback's `state` doesn't match, the callback shows the `OAuth2Error` code.

## Environment

| Variable               | Purpose                                                                                               |
| ---------------------- | ----------------------------------------------------------------------------------------------------- |
| `GITHUB_CLIENT_ID`     | From your GitHub OAuth app                                                                            |
| `GITHUB_CLIENT_SECRET` | From your GitHub OAuth app                                                                            |
| `SESSION_SECRET`       | Encrypts the session and state cookies; 32+ characters. If empty, a random one is made on each start. |
| `APP_URL`              | Where the app is served, default `http://localhost:3000`. The callback URL is built from it.          |

## Where to look

- [app/login/route.ts](app/login/route.ts): `authorize` makes the GitHub URL; `state` and the PKCE verifier go into a short-lived encrypted cookie.
- [app/callback/route.ts](app/callback/route.ts): `callback` checks `state` and exchanges the code, `getUser` reads the profile, and the session cookie is set.
- [lib/auth.ts](lib/auth.ts): the `GitHubClient` and `getSession`.
