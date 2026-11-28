# hono-jwt

[@tbdhdev/auth-jwt](../../packages/jwt) in a Hono API: issue ES256 tokens, publish the public key as a JWKS, and verify bearer tokens against it. There is no UI.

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

## Try it

Get a token, call the protected route with it, and look at the published keys:

```sh
TOKEN=$(curl -s -X POST localhost:3000/token -H 'content-type: application/json' -d '{"user":"ada"}' | jq -r .token)
curl localhost:3000/me -H "authorization: Bearer $TOKEN"
curl localhost:3000/.well-known/jwks.json
```

`/me` answers 401 for a missing, tampered or expired token (tokens last 15 minutes). The signing key is generated on each start, so old tokens stop verifying after a restart.

`/token` hands a token to anyone who asks. A real app checks a password or session first.

## Endpoints

| Route                        | Does                                                            |
| ---------------------------- | --------------------------------------------------------------- |
| `POST /token`                | `{"user": "<name>"}` → `{"token": "..."}`                       |
| `GET /me`                    | Verifies `Authorization: Bearer <token>` and returns its claims |
| `GET /.well-known/jwks.json` | The public signing key                                          |

## Where to look

- [src/server.ts](src/server.ts): `sign` with a `kid`, and `verify` with `createRemoteJwks`, which fetches and caches the keys from `/.well-known/jwks.json` the way a separate API would.
