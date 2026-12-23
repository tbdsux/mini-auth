# @tbdhdev/auth-jwt

Zero-dependency JWT sign and verify for Node 24+ and edge runtimes. Built only on Web Crypto and `fetch`.

Opinions: `verify` needs an explicit `algorithms` allow-list (a token's header never picks the algorithm), `none` is never accepted, tokens with a `crit` header are rejected, segments must be strict base64url (no `+`, `/`, `=` or whitespace, so a token has one spelling), and every failed check throws a `JwtError`.

Algorithms: HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA (Ed25519; `Ed25519` is accepted as an alias).

## Install

```sh
npm install @tbdhdev/auth-jwt
```

## Sign

```ts
import { sign } from "@tbdhdev/auth-jwt";

const token = await sign({ sub: "user-1", aud: "api" }, privateKey, { alg: "ES256", kid: "2026-11", expiresIn: 3600 });
```

`key` is a `CryptoKey`, a private JWK, or a string HMAC secret. `expiresIn` (seconds) sets `exp` and must be a finite number; other claims, such as `iat`, are yours to set.

## Verify

```ts
import { verify } from "@tbdhdev/auth-jwt";

const claims = await verify(token, {
  key: publicKey, // or jwks
  algorithms: ["ES256"],
  issuer: "https://auth.example.com", // optional: iss must be one of these
  audience: "api", // optional: aud must include one of these
  clockTolerance: 30, // optional, seconds; default 0. Must be a finite number >= 0 (NaN throws)
  now: new Date(), // optional
});
```

`key` is a `CryptoKey`, a JWK (of a private one, only the public half is used), or a string HMAC secret.

Checks the signature and, when present, `exp`, `nbf` and `iat` (which must be numbers, and `iat` not in the future). `issuer` and `audience` are checked only when you set them. Claims you need, such as `exp` or `sub`, are not required by default: check them on the result.

## Remote JWKS

```ts
import { createRemoteJwks, verify } from "@tbdhdev/auth-jwt";

const jwks = createRemoteJwks("https://auth.example.com/.well-known/jwks.json"); // create once, reuse

const claims = await verify(token, { jwks, algorithms: ["RS256"], issuer: "https://auth.example.com" });
```

The key set is fetched on first use and cached for 10 minutes, so a key the issuer removes stops working within that time. When no cached key verifies a token (an unknown `kid`, or keys rotated under the same one), it is refetched sooner, at most once a minute so forged tokens can't flood the endpoint. A failed refetch (say, an IdP outage) keeps the keys that worked, and is tried again after a minute; a fetch that takes more than 5 seconds counts as failed. Only keys whose `kid`, `alg`, `use` and `key_ops` fit the token are tried; entries that aren't objects are skipped. The URL must be https (plain `http:` only on localhost), and redirects are refused. Pass `{ fetch }` to use your own fetch, and hand it the `init` it gets: the timeout is its `signal`.

`jwks` also takes a `Jwk[]`, or any `(refresh: boolean) => Promise<Jwk[]>`.

## Decode without verifying

```ts
import { decodeUnverified } from "@tbdhdev/auth-jwt";

const { header, payload } = decodeUnverified(token);
```

Does **not** check the signature or any claim: never trust what it returns. Use it only to look at a token, e.g. to read `iss` and pick which issuer to verify against.
