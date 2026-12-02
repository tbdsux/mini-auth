# @tbdhdev/auth-oidc-provider

Minimal, storage-agnostic OpenID Connect provider (authorization server) for Node 24+ and edge runtimes. One `handle(request): Promise<Response>` built only on web-standard `Request`/`Response` and Web Crypto, so it mounts in Cloudflare Workers, Deno, Bun, Hono, Next.js route handlers or Node's `fetch`-style servers. Use it to be the identity provider ("Sign in with Acme") for your own apps.

You bring the storage and the login page; the library handles the protocol.

Opinions: authorization code flow for users (plus client credentials for machine-to-machine), PKCE (S256) required for every client, `redirect_uri` must match a registered one exactly, auth codes are single-use and live 60 seconds, refresh tokens rotate on every use, and tokens and codes are stored only as SHA-256 hashes.

## Setup

```ts
import { OidcProvider, type SigningJwk } from "@tbdhdev/auth-oidc-provider";

const provider = new OidcProvider({
  issuer: "https://id.example.com", // endpoints are served under this URL's path
  keys: [JSON.parse(env.OIDC_SIGNING_KEY) as SigningJwk], // see "Signing keys"
  store, // see "Storage"
  // Called on /authorize after the client and redirect_uri check out.
  async authenticate(request, { client, scopes }) {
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

| Endpoint                                    | Method    |
| ------------------------------------------- | --------- |
| `{issuer}/.well-known/openid-configuration` | GET       |
| `{issuer}/authorize`                        | GET, POST |
| `{issuer}/token`                            | POST      |
| `{issuer}/revoke`                           | POST      |
| `{issuer}/jwks`                             | GET       |
| `{issuer}/userinfo`                         | GET, POST |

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
];
```

A client must use the auth method it is registered with. Secrets are compared in constant time.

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

`takeCode` and `takeRefreshToken` must read and delete in one atomic step (`DELETE ... RETURNING`, `GETDEL`), or a code or refresh token can be redeemed twice by racing requests. Cloudflare KV is not atomic; use D1 or a Durable Object there.

## Signing keys

Keys are private JWKs with a `kid`: ES256 (P-256) or RS256. The first key signs; all are published at `/jwks`, so rotate by putting a new key first and dropping the old one once its tokens have expired. Generate one once and keep it as a secret:

```ts
const { privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
const jwk = { ...(await crypto.subtle.exportKey("jwk", privateKey)), kid: "2026-11" };
console.log(JSON.stringify(jwk)); // store as OIDC_SIGNING_KEY
```

## Tokens

- **id_token**: `iss`, `sub`, `aud` (the client), `iat`, `exp`, `auth_time`, `nonce` (when sent), plus your `claims`. Issued when `openid` is granted, on both code and refresh grants.
- **access token**: a JWT (RFC 9068, `typ: at+jwt`) with `iss`, `sub`, `aud` (the issuer), `client_id`, `scope`, `jti`. `/userinfo` accepts it; your own APIs can verify it against `/jwks`. It is stateless, so it stays valid until `exp` even after the refresh token is gone. From the client credentials grant, `sub` is the `client_id`, and it comes alone: no refresh token or id_token.
- **refresh token**: opaque, always issued for users, single-use. Each refresh returns a new one carrying the original scopes; the request may narrow the access token's `scope`, never widen it. An absent or empty `scope` keeps the original grant. `offline_access` is accepted (by default) but changes nothing, so clients that ask for it work.

## Revocation

`/revoke` (RFC 7009) deletes a refresh token, authenticating the client the same way as `/token`. Only the client a token was issued to may revoke it; another client gets `invalid_grant` and the token stays valid. Unknown, expired and already revoked tokens answer 200, as the RFC requires. Access tokens are stateless JWTs and cannot be revoked: they answer `unsupported_token_type` and expire on their own, so keep `accessTokenTtl` short. `token_type_hint` is ignored.

## Errors

`/authorize` with an unknown `client_id` or unregistered `redirect_uri` answers 400 JSON and never redirects (RFC 6749 §4.1.2.1). Other authorization errors (`unsupported_response_type`, `invalid_scope`, missing PKCE) redirect back with `error`, `error_description`, `state` and `iss` (RFC 9207). `/token` and `/revoke` errors are RFC 6749 §5.2 JSON: `invalid_client` (401), `invalid_grant`, `invalid_scope`, `unauthorized_client`, `unsupported_grant_type`, `unsupported_token_type`, `invalid_request` (400). A client registered with an empty `clientSecret` never authenticates. Codes and refresh tokens are rejected from their `expiresAt` second on. `/userinfo` responses send `Cache-Control: no-store`; it answers 401 `invalid_token` or 403 `insufficient_scope` with a `WWW-Authenticate` challenge (RFC 6750).

## Not supported

- Implicit and hybrid flows (`response_type` other than `code`), `response_mode` other than `query`.
- Dynamic client registration, consent screens, SAML.
- `prompt` (including `prompt=none` silent sign-in), `max_age`, `login_hint`, `acr`: they reach your `authenticate` hook in the request URL; the provider does not act on them.
- Request objects (JAR, PAR), `private_key_jwt` and mTLS client auth, token introspection, RP-initiated logout.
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
