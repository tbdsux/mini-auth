# @tbdhdev/auth-oidc-provider

Minimal, storage-agnostic OpenID Connect provider (authorization server) for Node 24+ and edge runtimes. One `handle(request): Promise<Response>` built only on web-standard `Request`/`Response` and Web Crypto, so it mounts in Cloudflare Workers, Deno, Bun, Hono, Next.js route handlers or Node's `fetch`-style servers. Use it to be the identity provider ("Sign in with Acme") for your own apps.

You bring the storage and the login page; the library handles the protocol.

Opinions: authorization code flow for users (plus client credentials for machine-to-machine and the device flow for CLIs and TVs), PKCE (S256) required for every client, `redirect_uri` must match a registered one exactly, auth codes are single-use and live 60 seconds, refresh tokens rotate on every use, and tokens and codes are stored only as SHA-256 hashes.

## Install

```sh
npm install @tbdhdev/auth-oidc-provider
```

## Setup

```ts
import { OidcProvider, type SigningJwk } from "@tbdhdev/auth-oidc-provider";

const provider = new OidcProvider({
  issuer: "https://id.example.com", // endpoints are served under this URL's path
  keys: [JSON.parse(env.OIDC_SIGNING_KEY) as SigningJwk], // see "Signing keys"
  store, // see "Storage"
  // Called on /authorize after the client and redirect_uri check out.
  async authenticate(request, { client, scopes, params }) {
    const user = await getSessionUser(request); // your own session

    if (!user) {
      // Send them to your login page, which returns to this same /authorize URL afterwards.
      return Response.redirect(`https://id.example.com/login?next=${encodeURIComponent(request.url)}`, 302);
    }

    return { sub: user.id, authTime: user.loggedInAt }; // authTime in seconds, defaults to now
  },
  // Claims for the id_token and /userinfo, per granted scope.
  async claims(sub, scopes) {
    const user = await db.users.get(sub);

    return {
      ...(scopes.includes("email") && { email: user.email, email_verified: true }),
      ...(scopes.includes("profile") && { name: user.name }),
    };
  },
  scopes: ["openid", "profile", "email", "offline_access"], // the default; anything else is invalid_scope
  accessTokenTtl: 3600, // access token and id_token, seconds (default)
  refreshTokenTtl: 30 * 86400, // renewed on each refresh (default)
});

// Cloudflare Workers
export default { fetch: (request: Request) => provider.handle(request) };
```

| Endpoint                                    | Method    | Served                                    |
| ------------------------------------------- | --------- | ----------------------------------------- |
| `{issuer}/.well-known/openid-configuration` | GET       | Always                                    |
| `{issuer}/authorize`                        | GET, POST | Always                                    |
| `{issuer}/token`                            | POST      | Always                                    |
| `{issuer}/revoke`                           | POST      | Always                                    |
| `{issuer}/introspect`                       | POST      | Always                                    |
| `{issuer}/jwks`                             | GET       | Always                                    |
| `{issuer}/userinfo`                         | GET, POST | Always                                    |
| `{issuer}/par`                              | POST      | Only when the store saves pushed requests |
| `{issuer}/device_authorization`             | POST      | Only with `deviceVerificationUri`         |
| `{issuer}/logout`                           | GET, POST | Only with a `logout` hook                 |

Anything else returns 404. Clients point at the issuer and discover the rest, e.g. with [@tbdhdev/auth-oauth](../oauth): `new OAuth2Client({ issuer: "https://id.example.com", clientId, clientSecret })`.

## Clients

```ts
const clients = [
  // Confidential: authenticates with HTTP Basic by default.
  { clientId: "dashboard", clientSecret: "...", redirectUris: ["https://dash.example.com/callback"] },
  // Or with client_secret / client_id in the form body.
  { clientId: "wiki", clientSecret: "...", redirectUris: [...], tokenEndpointAuthMethod: "client_secret_post" },
  // Public (SPA, mobile): no secret, PKCE alone.
  { clientId: "mobile", redirectUris: ["com.example.app:/callback"] },
  // Machine-to-machine: a backend job that calls your APIs as itself, with no user.
  { clientId: "billing", clientSecret: "...", redirectUris: [], clientCredentialsScopes: ["invoices:read"] },
  // A CLI that signs in with the device flow.
  { clientId: "cli", redirectUris: [], deviceAuthorization: true },
  // Where /logout may send users back to, for RP-initiated logout.
  { clientId: "shop", clientSecret: "...", redirectUris: [...], postLogoutRedirectUris: ["https://shop.example.com/"] },
];
```

A client must use the auth method it is registered with. Secrets are compared in constant time.

To keep secrets out of your database, store `clientSecretHash` instead of `clientSecret`: the secret's SHA-256, unpadded base64url. Generate a long random secret, show it once, and keep only the hash. SHA-256 is fast to guess against, so never use a secret a person made up:

```ts
import { createHash, randomBytes } from "node:crypto";

const secret = randomBytes(32).toString("base64url"); // give this to the client
const clientSecretHash = createHash("sha256").update(secret).digest("base64url"); // store this
```

Only clients with `clientCredentialsScopes` may use the client credentials grant, and only if they are confidential (not `tokenEndpointAuthMethod: "none"`). They may request any of those scopes, and get all of them when they send no `scope`; `openid` is always refused, as there is no user. These scopes need not be in the provider's `scopes`. With [@tbdhdev/auth-oauth](../oauth): `await client.clientCredentials({ scopes: ["invoices:read"] })`.

## Storage

Implement `ProviderStore` on any database or KV. `id` is a SHA-256 hash of the code or token, safe to store; every record has `expiresAt` (seconds) so you can expire it with a TTL.

```ts
const store: ProviderStore = {
  getClient: (clientId) => db.clients.get(clientId),
  saveCode: (id, code) => kv.put(`code:${id}`, JSON.stringify(code), { expirationTtl: 60 }),
  takeCode: (id) => takeOnce(`code:${id}`),
  saveRefreshToken: (id, grant) => db.refreshTokens.insert({ id, ...grant }),
  takeRefreshToken: (id) => db.refreshTokens.deleteReturning(id),
};
```

The device flow and PAR need more methods, all optional: `saveDeviceCode`, `getDeviceCode` and `takeDeviceCode` (keyed by a hash of the user code), and `savePushedRequest`, `getPushedRequest` and `deletePushedRequest` (keyed by a hash of the request_uri). Each record also has `expiresAt`.

`takeCode`, `takeRefreshToken` and `takeDeviceCode` must read and delete in one atomic step (`DELETE ... RETURNING`, `GETDEL`), or a code or refresh token can be redeemed twice by racing requests. Cloudflare KV is not atomic; use D1 or a Durable Object there.

## Signing keys

Keys are private JWKs with a `kid`: ES256 (P-256) or RS256. The first key signs; all are published at `/jwks`, so rotate by putting a new key first and dropping the old one once its tokens have expired. Generate one once and keep it as a secret:

```ts
const { privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
const jwk = { ...(await crypto.subtle.exportKey("jwk", privateKey)), kid: "2026-11" };
console.log(JSON.stringify(jwk)); // store as OIDC_SIGNING_KEY
```

## Tokens

- **id_token**: `iss`, `sub`, `aud` (the client), `iat`, `exp`, `auth_time`, `nonce` (when sent), plus your `claims`. Issued when `openid` is granted, on both code and refresh grants.
- **access token**: a JWT (RFC 9068, `typ: at+jwt`) with `iss`, `sub`, `aud` (the issuer), `client_id`, `scope`, `jti`, and `cnf.jkt` when DPoP-bound. `/userinfo` accepts it; your own APIs can verify it against `/jwks`. It is stateless, so it stays valid until `exp` even after the refresh token is gone. From the client credentials grant, `sub` is the `client_id`, and it comes alone: no refresh token or id_token.
- **refresh token**: opaque, always issued for users, single-use. Each refresh returns a new one carrying the original scopes; the request may narrow the access token's `scope`, never widen it. An absent or empty `scope` keeps the original grant. `offline_access` is accepted (by default) but changes nothing, so clients that ask for it work.

## Device flow

For CLIs and TVs (RFC 8628). Set `deviceVerificationUri` to a page of yours, give the store the three device code methods, and set `deviceAuthorization: true` on the clients that may use it (off by default: anyone can start a device flow with a client_id and trick a user into approving it).

```ts
const provider = new OidcProvider({ ...options, deviceVerificationUri: "https://id.example.com/device" });

// Your /device page, for a signed-in user who typed the code their device shows (any case, dash optional).
const request = await provider.deviceRequest(userCode); // { client, scopes }, or undefined: wrong, expired or answered

// Show the client and scopes, and only on the user's click:
await provider.approveDevice(userCode, { sub: user.id }); // or provider.denyDevice(userCode)
```

User codes are 8 letters with no vowels (`BCDF-GHJK`) and live 10 minutes; the device polls every 5 seconds and gets `authorization_pending` until the user answers, then tokens (or `access_denied`, `expired_token`). The device code redeems once. User codes are short enough to guess, so rate-limit lookups on your page, per user (e.g. with [@tbdhdev/auth-rate-limit](../rate-limit)), and protect its form from CSRF.

## Pushed authorization requests (PAR)

Give the store `savePushedRequest` and `getPushedRequest` and `/par` (RFC 9126) is served: a client POSTs its authorization request there, authenticated like a token request, and sends the browser to `/authorize?client_id=…&request_uri=…`. A pushed request is checked when it is pushed, so errors come back as JSON instead of a redirect. Its `request_uri` lives 10 minutes, long enough for a trip through your login page, and works only with the client that pushed it. Add `deletePushedRequest` to make it single-use, as the RFC recommends: it is called once the request has led to a code, so the trip through your login page still works. Clients without PAR keep working.

In your `authenticate` hook, read the request's parameters (`prompt`, `login_hint`...) from `params`, not from `request.url`, which has only the `request_uri`. They are the same when the browser comes back from your login page, so to honor `prompt=login`, remember that the user just signed in.

## Logout

A `logout` hook enables `/logout` (OpenID Connect RP-Initiated Logout):

```ts
const provider = new OidcProvider({
  ...options,
  async logout(request, { client, sub, redirectUri = "/" }) {
    const user = await getSessionUser(request);

    // Without an id_token_hint for this user, any site could sign them out: ask first.
    if (user && user.id !== sub) return confirmSignOutPage(redirectUri);

    return new Response(null, { status: 303, headers: { location: redirectUri, "set-cookie": clearSessionCookie() } });
  },
});
```

Before the hook runs, the provider checks the `id_token_hint` (signature and issuer; an expired one is fine), that `client_id` matches it, and that `post_logout_redirect_uri` is one of the client's `postLogoutRedirectUris`; `redirectUri` then carries `state`. A failed check answers 400 and never redirects.

## Introspection

`/introspect` (RFC 7662) answers whether an access token is active, with its claims (`sub`, `scope`, `client_id`, `exp`, `token_type`...), for resource servers that would rather ask than verify JWTs. Any confidential client may call it; public clients get `invalid_client`. Refresh tokens and unknown, forged or expired tokens are `{ "active": false }`.

## DPoP

A token request with a valid `DPoP` proof (RFC 9449) gets tokens bound to the proof's key: the access token has `cnf.jkt` and `token_type: "DPoP"`, and a public client's refresh token works only with a proof from the same key. `/userinfo` then needs `Authorization: DPoP <token>` and a proof for that request; the same token as `Bearer` is refused. Proofs are ES256 or RS256, and are checked for `typ`, signature, `htm`, `htu`, `ath`, and an `iat` within 60 seconds. Clients without DPoP get Bearer tokens as before. With [@tbdhdev/auth-oauth](../oauth): `new OAuth2Client({ ..., dpop: createDPoP(keyPair) })`.

## Your own APIs

```ts
const claims = await provider.verifyAccessToken(request); // undefined: answer 401
```

Reads `Authorization: Bearer` or `DPoP`, and checks the signature, issuer, expiry and, for DPoP-bound tokens, the proof. `htu` is checked against `request.url`, so behind a proxy pass a request with the public URL.

## Revocation

`/revoke` (RFC 7009) deletes a refresh token, authenticating the client the same way as `/token`. Only the client a token was issued to may revoke it; another client gets `invalid_grant` and the token stays valid. Unknown, expired and already revoked tokens answer 200, as the RFC requires. Access tokens are stateless JWTs and cannot be revoked: they answer `unsupported_token_type` and expire on their own, so keep `accessTokenTtl` short. `token_type_hint` is ignored.

## Errors

`/authorize` with an unknown `client_id` or unregistered `redirect_uri` answers 400 JSON and never redirects (RFC 6749 §4.1.2.1). Other authorization errors (`unsupported_response_type`, `invalid_scope`, missing PKCE) redirect back with `error`, `error_description`, `state` and `iss` (RFC 9207). `/token`, `/revoke`, `/introspect`, `/par` and `/device_authorization` errors are RFC 6749 §5.2 JSON: `invalid_client` (401), `invalid_grant`, `invalid_scope`, `unauthorized_client`, `unsupported_grant_type`, `unsupported_token_type`, `invalid_dpop_proof`, `invalid_request` (400), plus the device flow's `authorization_pending`, `access_denied` and `expired_token`. An unknown or expired `request_uri` at `/authorize` answers 400 `invalid_request_uri` without redirecting. A client registered with an empty `clientSecret`, or the hash of one, never authenticates. Codes and refresh tokens are rejected from their `expiresAt` second on. `/userinfo` responses send `Cache-Control: no-store`; it answers 401 `invalid_token` or 403 `insufficient_scope` with a `WWW-Authenticate` challenge (RFC 6750).

## Not supported

- Implicit and hybrid flows (`response_type` other than `code`), `response_mode` other than `query`.
- Dynamic client registration, consent screens, SAML.
- `prompt` (including `prompt=none` silent sign-in), `max_age`, `login_hint`, `acr_values`: they reach your `authenticate` hook in `params`; the provider does not act on them.
- Request objects (JAR), requiring PAR, `private_key_jwt` and mTLS client auth, front- and back-channel logout.
- DPoP server nonces and `jti` replay tracking: a proof can be replayed within its 60 seconds, for the same method, URL and token. The `dpop_jkt` authorization parameter.
- `slow_down` in the device flow: polls are not timed, so a device polling too fast is not told to back off.
- Introspecting refresh tokens.
- Revoking access tokens (see "Revocation"), and limiting which scopes a user-facing client may request.
- Revoking tokens issued from a reused code or refresh token (they are only refused).
- CORS headers: browser apps calling `/token` or `/userinfo` cross-origin need you to add them around `handle`.

## Development

```sh
pnpm install
pnpm check      # typecheck + test (format and lint run from the repo root)
pnpm test       # node --test: @tbdhdev/auth-oauth's client signs in against this provider
pnpm build      # tsdown -> dist/
```

## License

[MIT](LICENSE)
