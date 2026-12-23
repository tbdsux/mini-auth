# @tbdhdev/auth-oauth

Opinionated, zero-dependency OAuth2 client for Node 24+ and edge runtimes. Built only on web-standard `fetch` and Web Crypto.

Opinions: PKCE (S256) and `state` are always on, endpoints come from discovery, requests need https (plain `http:` only on localhost) and never follow redirects, and protocol failures (server errors, a bad `state` or `iss`, an invalid id_token) are an `OAuth2Error` with a `code`. Setup and discovery problems, such as a missing endpoint or a non-https URL, throw a plain `Error`.

Every request to the server times out after 30 seconds, with the `TimeoutError` of `AbortSignal.timeout`. The timeout is the `signal` in the `init` your own `fetch` option gets: pass it on, or replace it for another limit.

## Install

```sh
npm install @tbdhdev/auth-oauth
```

## Runtimes

The same build runs on Node 24+, Deno, Bun and edge runtimes such as Cloudflare Workers and Vercel Edge: the library uses only web-standard APIs, and the build is platform-neutral ES2022. Every `pnpm check` signs in through Google inside workerd (Cloudflare's runtime); Deno and Bun were smoke-tested once.

In a browser, only public clients (PKCE, no secret) make sense, `crypto.subtle` needs HTTPS or `localhost`, and many providers block token requests from browsers (CORS).

## Authorization code

```ts
import { OAuth2Client } from "@tbdhdev/auth-oauth";

const client = new OAuth2Client({
  issuer: "https://auth.example.com", // endpoints discovered via RFC 8414 / OIDC
  clientId: "...",
  clientSecret: "...", // optional; sent with HTTP Basic by default
});

// 1. Redirect the user. Save state, codeVerifier and nonce in their session.
const { url, state, codeVerifier, nonce } = await client.authorize({
  redirectUri: "https://app.example.com/callback",
  scopes: ["openid", "profile"], // "openid" adds a nonce
});

// 2. On the callback: checks state (a missing or empty stored state is rejected), error and iss, exchanges the code, and verifies the id_token.
const tokens = await client.callback(request.url, { redirectUri, state, codeVerifier, nonce });
tokens.idTokenClaims?.sub; // set only after verification
```

## OpenID Connect

When the token response has an `id_token`, it is verified before you see it: its signature is checked against the issuer's JWKS (RS*, PS*, ES*, EdDSA with `Ed25519` as an alias; `none`, HMAC and `crit` headers are rejected; only keys whose `kid`, `alg`, `use` and `key_ops` fit are tried), along with `iss`, `aud`, `azp`, `exp`, `iat` (not in the future), `nbf` (60s clock skew) and `nonce`. Signature and key handling come from [@tbdhdev/auth-jwt](../jwt), inlined at build time, so @tbdhdev/auth-oauth still has no dependencies. Keys are cached and refetched when none of them verifies the token (an unknown `kid`, or keys rotated under the same one), at most once a minute; a failed refetch keeps the keys that worked. A token with several audiences must have an `azp`. On `refresh`, a new id_token must have the same `sub` and `iss`; without one, the old id_token is kept.

```ts
const claims = await client.verifyIdToken(idToken, { nonce }); // verify one yourself
```

## Providers

Each provider is its own import, with its endpoints, default scopes and claims built in. All share `authorize` / `callback` / `refresh` / `revoke`. Any other OpenID Connect server works through `OAuth2Client` with its `issuer`.

### Google

```ts
import { GoogleClient } from "@tbdhdev/auth-oauth/providers/google";

const google = new GoogleClient({
  clientId: "...apps.googleusercontent.com",
  clientSecret: "...",
  hostedDomain: "acme.com", // optional: only accept this Workspace domain
});

// Scopes default to openid email profile. offline: true asks for a refresh token.
const { url, state, codeVerifier, nonce } = await google.authorize({ redirectUri, offline: true });

const tokens = await google.callback(request.url, { redirectUri, state, codeVerifier, nonce });
tokens.idTokenClaims; // GoogleClaims: sub, email, email_verified, name, picture, hd...
```

Google's endpoints are built in, so there is no discovery request. Pass `issuer` to use a Google-compatible server instead (such as a local emulator); its endpoints are then discovered.

`hostedDomain` is enforced on the verified id_token, not just sent as the `hd` hint, so it needs the `openid` scope.

`offline: true` sets `access_type=offline` and `prompt=consent`, since Google only issues a refresh token on consent.

**User id:** `tokens.idTokenClaims.sub`. It never changes for a Google account; the email can.

### GitHub

```ts
import { GitHubClient } from "@tbdhdev/auth-oauth/providers/github";

const github = new GitHubClient({ clientId: "...", clientSecret: "..." });

// Scopes default to read:user user:email.
const { url, state, codeVerifier } = await github.authorize({ redirectUri });
const tokens = await github.callback(request.url, { redirectUri, state, codeVerifier });

// GitHub has no OpenID Connect: identity comes from the API.
const user = await github.getUser(tokens.accessToken);
user.email; // primary verified email (needs user:email), else the public one
user.emailVerified;

await github.revoke(tokens.accessToken); // GitHub's own revoke API
```

Works for OAuth Apps and GitHub Apps. For GitHub Enterprise or an emulator, set `baseUrl` (web host) and `apiUrl` (REST API root). `refresh` only applies to GitHub Apps with expiring user tokens.

**User id:** `String((await github.getUser(tokens.accessToken)).id)`. There is no id_token, so no `sub`. Don't use `login`: users can rename themselves.

### Microsoft

Microsoft Entra ID (work and school) and personal Microsoft accounts.

```ts
import { MicrosoftClient } from "@tbdhdev/auth-oauth/providers/microsoft";

const microsoft = new MicrosoftClient({
  clientId: "...",
  clientSecret: "...",
  tenant: "common", // default; or organizations, consumers, a tenant ID or a domain
});

// Scopes default to openid profile email. offline: true adds offline_access for a refresh token.
const { url, state, codeVerifier, nonce } = await microsoft.authorize({ redirectUri, offline: true });

const tokens = await microsoft.callback(request.url, { redirectUri, state, codeVerifier, nonce });
tokens.idTokenClaims; // MicrosoftClaims: sub, tid, oid, preferred_username, email, name
```

Microsoft's endpoints are built in. Pass `issuer` to use a Microsoft-compatible server instead (such as a local emulator); its endpoints are then discovered.

The id_token's issuer holds the account's own tenant, so it is checked against the token's `tid`. With `consumers`, `organizations`, a tenant ID or a domain, the tenant must match too; a domain is resolved to its tenant ID with one request, then cached.

There is no `revoke`: Microsoft has no revocation endpoint.

**User id:** `tokens.idTokenClaims.sub`. It is different in each app registration; to match a user across your apps, use `oid` together with `tid`. Never use `email`: Microsoft doesn't verify it and tenant admins can edit it.

### Apple

```ts
import { AppleClient } from "@tbdhdev/auth-oauth/providers/apple";

const apple = new AppleClient({
  clientId: "com.example.web", // Services ID (web) or bundle ID (native)
  teamId: "...",
  keyId: "...",
  privateKey: "-----BEGIN PRIVATE KEY-----...", // contents of the .p8 file
});

// Scopes default to name email. A nonce is always sent.
const { url, state, codeVerifier, nonce } = await apple.authorize({ redirectUri });

// With name or email, Apple POSTs the callback: pass the form body.
const tokens = await apple.callback(new URLSearchParams(await request.text()), {
  redirectUri,
  state,
  codeVerifier,
  nonce,
});
tokens.idTokenClaims; // AppleClaims: sub, email, email_verified, is_private_email
tokens.user?.name; // { firstName, lastName }, on the user's first sign-in only
```

The client secret is a short-lived ES256 JWT signed with your key. It is made and cached for you; the key never leaves your process.

The callback is a cross-site POST, so the cookie holding `state` needs `SameSite=None`.

Apple sends the name once, on the user's first sign-in: save it then. It arrives unsigned through the browser, so read the email from `idTokenClaims`, not from the form.

Pass `issuer` to use an Apple-compatible server instead, such as a local emulator.

**User id:** `tokens.idTokenClaims.sub`. It is the same for all apps of one developer team. The email may be a private relay address (`is_private_email`).

### Okta

```ts
import { OktaClient } from "@tbdhdev/auth-oauth/providers/okta";

const okta = new OktaClient({
  issuer: "https://dev-123.okta.com/oauth2/default", // or the org server, https://dev-123.okta.com
  clientId: "...",
  clientSecret: "...",
});

// Scopes default to openid profile email. offline: true adds offline_access for a refresh token.
const { url, state, codeVerifier, nonce } = await okta.authorize({ redirectUri });

const tokens = await okta.callback(request.url, { redirectUri, state, codeVerifier, nonce });
```

OpenID Connect: the endpoints are discovered from `issuer`.

**User id:** `tokens.idTokenClaims.sub`, the Okta user id.

### Clerk

Sign in with Clerk as an OAuth / OpenID Connect provider.

```ts
import { ClerkClient } from "@tbdhdev/auth-oauth/providers/clerk";

const clerk = new ClerkClient({
  issuer: "https://clerk.example.com", // your Frontend API URL, or https://<slug>.clerk.accounts.dev
  clientId: "...",
  clientSecret: "...",
});

// Scopes default to openid profile email. offline: true adds offline_access for a refresh token.
const { url, state, codeVerifier, nonce } = await clerk.authorize({ redirectUri });

const tokens = await clerk.callback(request.url, { redirectUri, state, codeVerifier, nonce });
tokens.idTokenClaims; // ClerkClaims: sub, email, email_verified, name, picture, org_id, org_slug, org_role
```

The endpoints are discovered from `issuer`. The `org_*` claims are set when the user has an active organization.

**User id:** `tokens.idTokenClaims.sub`, the Clerk user id.

### Cognito

Amazon Cognito user pool sign-in.

```ts
import { CognitoClient } from "@tbdhdev/auth-oauth/providers/cognito";

const cognito = new CognitoClient({
  region: "us-east-1",
  userPoolId: "us-east-1_AbCdEfGhI",
  clientId: "...",
  clientSecret: "...",
});

// Scopes default to openid profile email.
const { url, state, codeVerifier, nonce } = await cognito.authorize({ redirectUri });

const tokens = await cognito.callback(request.url, { redirectUri, state, codeVerifier, nonce });
tokens.idTokenClaims; // CognitoClaims: sub, cognito:username, cognito:groups, email, email_verified
```

Discovery points the client at your pool's hosted UI domain, so only the region and pool ID are needed. Pass `issuer` instead of both to use a Cognito-compatible server, such as a local emulator.

**User id:** `tokens.idTokenClaims.sub`. It is unique within one user pool.

### Slack

"Add to Slack": installs your Slack app into a workspace (OAuth v2) and returns its bot token.

```ts
import { SlackClient } from "@tbdhdev/auth-oauth/providers/slack";

const slack = new SlackClient({ clientId: "...", clientSecret: "..." });

const { url, state, codeVerifier } = await slack.authorize({
  redirectUri,
  scopes: ["chat:write"], // bot scopes: at least one
  userScopes: ["users:read"], // optional: also get a token for the installing user
});

const tokens = await slack.callback(request.url, { redirectUri, state, codeVerifier });
tokens.accessToken; // the bot token
tokens.team; // { id, name }
tokens.authedUser; // { id, accessToken, scopes }: the installing user
// also: tokens.appId, tokens.botUserId, tokens.enterprise

await slack.revoke(tokens.accessToken); // Slack's auth.revoke
```

Slack issues no bot token without a bot scope, so `authorize` rejects an empty `scopes`. Scopes are sent comma-separated. For an emulator, set `baseUrl`.

For user sign-in only, use Sign in with Slack (OpenID Connect) through `OAuth2Client` with `issuer: "https://slack.com"`.

**User id:** There is no id_token, so no `sub`. An install belongs to a workspace: key it by `tokens.team.id` (`tokens.enterprise.id` for an org-wide install). The installing user is `tokens.authedUser.id`, which is only unique within its workspace, so store it together with the team id.

### Linear

```ts
import { LinearClient } from "@tbdhdev/auth-oauth/providers/linear";

const linear = new LinearClient({ clientId: "...", clientSecret: "..." });

// Scopes default to read.
const { url, state, codeVerifier } = await linear.authorize({ redirectUri });
const tokens = await linear.callback(request.url, { redirectUri, state, codeVerifier });

// Linear has no OpenID Connect: identity comes from the GraphQL API.
const viewer = await linear.getViewer(tokens.accessToken); // { id, name, displayName, email, avatarUrl }

await linear.revoke(tokens.accessToken);
```

Scopes are sent comma-separated. For an emulator, set `baseUrl` and `apiUrl`.

**User id:** `(await linear.getViewer(tokens.accessToken)).id`. There is no id_token, so no `sub`.

### Vercel

Sign in with Vercel.

```ts
import { VercelClient } from "@tbdhdev/auth-oauth/providers/vercel";

const vercel = new VercelClient({ clientId: "...", clientSecret: "..." }); // no secret: a public client (PKCE only)

// Scopes default to openid profile email. offline: true adds offline_access for a refresh token.
const { url, state, codeVerifier, nonce } = await vercel.authorize({ redirectUri });

const tokens = await vercel.callback(request.url, { redirectUri, state, codeVerifier, nonce });

const user = await vercel.getUser(tokens.accessToken); // userinfo: sub, email, email_verified, name, preferred_username, picture

await vercel.revoke(tokens.accessToken);
```

Vercel's endpoints are built in. For an emulator, set `baseUrl` and `apiUrl`.

**User id:** `tokens.idTokenClaims.sub` (needs the `openid` scope), or `(await vercel.getUser(tokens.accessToken)).sub`: the same value.

## Storing accounts

`toAccount` turns tokens into a row of Better Auth's `account` table, which links the provider's user to yours. Add `userId`:

```ts
import { toAccount } from "@tbdhdev/auth-oauth";

const tokens = await client.callback(request.url, { redirectUri, state, codeVerifier, nonce });
const accountId = tokens.idTokenClaims!.sub; // providers without an id_token: see each provider's User id above

const linked = await db.query.account.findFirst({
  where: and(eq(account.providerId, "google"), eq(account.accountId, accountId)),
});

if (!linked)
  await db.insert(account).values({ ...toAccount({ providerId: "google", accountId, tokens }), userId: user.id });
```

Find users by `providerId` and `accountId`, never by email. The row is `{ id, providerId, accountId, accessToken, refreshToken, idToken, accessTokenExpiresAt, refreshTokenExpiresAt, scope, createdAt, updatedAt }`, with `scope` comma-separated as Better Auth stores it. Tokens are copied as they are: encrypt them before storing, or leave them out if you never call the provider again. After a `refresh`, update the token columns from a new `toAccount`, keeping the row's `id` and `createdAt`.

## Other grants

```ts
await client.clientCredentials({ scopes: ["api"] });
await client.refresh(tokens); // keeps the old refresh token if the server doesn't rotate it
await client.revoke(tokens.refreshToken!, "refresh_token");
await client.introspect(accessToken); // RFC 7662, for resource servers: { active, sub, scope, ... }
```

## Pushed authorization requests (PAR)

```ts
const { url, state, codeVerifier, nonce } = await client.authorize({ redirectUri, scopes, par: true });
```

With `par: true` the request is POSTed to the server's `pushed_authorization_request_endpoint` first (RFC 9126), authenticating the client like a token request, and `url` carries only `client_id` and the `request_uri` it got back. The parameters never pass through the browser, so they can't be read or changed there. Everything else, including `callback`, works the same.

## Device flow

For CLIs and TVs that can't open a browser (RFC 8628), like `gh auth login`:

```ts
const device = await client.deviceAuthorization({ scopes: ["openid", "email"] });

console.log(`Open ${device.verificationUri} and enter ${device.userCode}`); // or show verificationUriComplete as a QR code

const tokens = await client.pollDeviceToken(device, { signal }); // resolves once the user approves
```

`pollDeviceToken` waits `interval` seconds between polls, 5 more after each `slow_down`, and keeps going through `authorization_pending`. It throws an `OAuth2Error` for `access_denied` or `expired_token`, and `signal`'s reason when it aborts, which also cancels a poll in flight. An id_token is verified (without a nonce, which the device flow doesn't have). Set `deviceAuthorizationEndpoint` for servers without discovery.

## Logout

```ts
// End your own session first, then send the user to the provider to end theirs (OpenID Connect RP-Initiated Logout).
const url = await client.logoutUrl({
  idTokenHint: tokens.idToken, // lets the provider sign out the right user without asking
  postLogoutRedirectUri: "https://app.example.com/", // must be registered at the provider
  state, // optional, echoed back
});
```

The URL comes from the server's `end_session_endpoint` (or the `endSessionEndpoint` option).

## DPoP

DPoP (RFC 9449) binds tokens to a key pair only your process holds, so a leaked access or refresh token is useless without it:

```ts
import { createDPoP, OAuth2Client } from "@tbdhdev/auth-oauth";

// Non-extractable: the private key can't be read out, even by your own code.
const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
const client = new OAuth2Client({ issuer, clientId, dpop: createDPoP(keyPair) });

const tokens = await client.callback(request.url, checks); // tokens.tokenType === "DPoP" when the server binds them
```

Every token request then carries a proof signed with the key. When the server asks for a nonce (`use_dpop_nonce`), the request is retried once with the nonce it sent. `createAuthFetch` sends DPoP-bound tokens as `Authorization: DPoP …` with a fresh proof per request, and retries once when the API asks for a nonce. Without the `dpop` option it throws for a DPoP-bound token (one stored earlier, say) instead of sending it as Bearer. Keep the key pair for as long as the tokens live: a new key can't use them. Only ES256 (P-256) keys are supported.

## Authenticated fetch

```ts
import { createAuthFetch } from "@tbdhdev/auth-oauth";

const api = createAuthFetch({
  client,
  origins: ["https://api.example.com"], // the only origins the token is sent to
  getNewToken: () => client.clientCredentials(),
  getStoredToken: () => loadTokens(), // optional
  storeToken: (tokens) => saveTokens(tokens), // optional
});

await api("https://api.example.com/things"); // adds Bearer (or DPoP), refreshes before expiry, retries once on 401
```

Redirects are refused with an `OAuth2Error` (`invalid_response`), so the token never follows one to another origin.

If `storeToken` throws, that call fails with its error, and later calls use the new tokens from memory. They are not saved again until the next renewal, so retry inside `storeToken` if losing them on a restart would sign the user out.

## Testing your sign-in locally

[emulate](https://emulate.dev) runs every provider above locally with real OAuth flows. Start one with `createEmulator({ service, port: 0, seed })` and point the client at `emulator.url`:

| Provider                   | Point it at the emulator with                                                   |
| -------------------------- | ------------------------------------------------------------------------------- |
| Google, Apple, Clerk       | `issuer: url`                                                                   |
| Microsoft                  | `issuer: \`${url}/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0\``                  |
| Okta                       | `issuer: \`${url}/oauth2/default\``                                             |
| Cognito (`service: "aws"`) | `issuer: \`${url}/cognito-idp/us-east-1_emulate\``, `clientId: "emulateclient"` |
| GitHub, Linear, Vercel     | `baseUrl: url, apiUrl: url`                                                     |
| Slack                      | `baseUrl: url`                                                                  |

Emulator gaps (emulate 0.14): Clerk id_tokens omit the nonce, so pass `nonce: false` to `authorize`; Vercel issues no id_token, so leave `openid` out of `scopes`; Apple doesn't check the client secret.

[src/providers/emulate.test.ts](src/providers/emulate.test.ts) signs in to every provider this way, including a small helper that clicks through the emulator's account picker.

## Development

```sh
pnpm install
pnpm check      # typecheck + test + test:edge (format and lint run from the repo root)
pnpm test       # node --test, no test framework
pnpm test:edge  # builds, then signs in inside workerd via Miniflare
pnpm build      # tsdown -> dist/
```

## License

[MIT](LICENSE)
