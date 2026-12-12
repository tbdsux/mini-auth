# hono-api-key

[@tbdhdev/auth-api-key](../../packages/api-key) in a Hono app: a page that creates API keys (each shown once), lists them by their `start` (e.g. `demo_sk_4fNq…`) with a revoke button, and an API route that answers only requests carrying a live key.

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

1. Name a key and click "Create key". The page shows the key once, with a curl command that uses it. Only a row for Better Auth's `apikey` table is kept: the key's hash, its `start`, and the name.
2. Run the curl command. `GET /api/whoami` answers with the key's name and `start`.
3. Click "Revoke" next to the key and run the command again: its row is gone, so the API answers 401.

Keys that fail the format or checksum are turned away before any lookup:

```sh
curl -i localhost:3000/api/whoami                                                  # 401: no key
curl -i localhost:3000/api/whoami -H 'authorization: Bearer demo_sk_typo'          # 401: malformed
curl -i localhost:3000/api/whoami -H "authorization: Bearer <your key>"            # 200, until revoked
```

## Where to look

- [src/server.ts](src/server.ts): `generateApiKey` in `POST /keys`, the delete in `POST /keys/:id/revoke`, and `isApiKey` then `hashApiKey`, a lookup by the `key` column and the `enabled` and `expiresAt` checks in `GET /api/whoami`.

The in-memory key table with no user accounts is marked `shortcut:` in the code: a real app inserts the rows into its `apikey` table with the owner's user id as `referenceId`.
