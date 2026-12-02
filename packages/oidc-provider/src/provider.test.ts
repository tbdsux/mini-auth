import assert from "node:assert/strict";
import { test } from "node:test";
// The client under test is @tbdhdev/auth-oauth's source, so this needs no build of it.
import { OAuth2Client, OAuth2Error } from "../../oauth/src/index.ts";
import { type AuthorizationCode, type Client, type Grant, OidcProvider, type SigningJwk } from "./index.ts";

const issuer = "http://localhost/oidc";
const redirectUri = "http://localhost/callback";

const clients: Client[] = [
  { clientId: "web", clientSecret: "s3cret:+&", redirectUris: [redirectUri] },
  { clientId: "post", clientSecret: "p", redirectUris: [redirectUri], tokenEndpointAuthMethod: "client_secret_post" },
  { clientId: "spa", redirectUris: [redirectUri] },
  // An unset env var: an empty secret must never authenticate.
  { clientId: "blank", clientSecret: "", redirectUris: [redirectUri], tokenEndpointAuthMethod: "client_secret_basic" },
  {
    clientId: "worker",
    clientSecret: "w",
    redirectUris: [],
    clientCredentialsScopes: ["invoices:read", "invoices:write"],
  },
  // Has a secret but authenticates without it, so it is a public client.
  {
    clientId: "public-worker",
    clientSecret: "x",
    redirectUris: [],
    tokenEndpointAuthMethod: "none",
    clientCredentialsScopes: ["invoices:read"],
  },
];

async function generateKey(alg: "ES256" | "RS256", kid: string): Promise<SigningJwk> {
  const params =
    alg === "ES256"
      ? { name: "ECDSA", namedCurve: "P-256" }
      : { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
  const { privateKey } = (await crypto.subtle.generateKey(params, true, ["sign", "verify"])) as CryptoKeyPair;

  return { ...(await crypto.subtle.exportKey("jwk", privateKey)), kid };
}

function take<T>(map: Map<string, T>, id: string): T | undefined {
  const value = map.get(id);

  map.delete(id);

  return value;
}

function authorizeUrl(params: Record<string, string>): string {
  return `${issuer}/authorize?${new URLSearchParams(params)}`;
}

function basic(id: string, secret: string): Record<string, string> {
  return { authorization: `Basic ${btoa(`${id}:${secret}`)}` };
}

function setup(keys: SigningJwk[]) {
  const codes = new Map<string, AuthorizationCode>();
  const refreshTokens = new Map<string, Grant>();

  const provider = new OidcProvider({
    issuer,
    keys,
    store: {
      getClient: (id) => clients.find((c) => c.clientId === id),
      saveCode: (id, code) => void codes.set(id, code),
      takeCode: (id) => take(codes, id),
      saveRefreshToken: (id, grant) => void refreshTokens.set(id, grant),
      takeRefreshToken: (id) => take(refreshTokens, id),
    },
    authenticate: (request) => {
      const user = request.headers.get("cookie")?.match(/user=(\w+)/)?.[1];

      return user ? { sub: user } : Response.redirect("http://localhost/login", 302);
    },
    claims: (sub, scopes) => (scopes.includes("email") ? { email: `${sub}@example.com` } : {}),
  });

  const fetch = (input: RequestInfo | URL, init?: RequestInit) => provider.handle(new Request(input, init));

  const client = (clientId: string, clientSecret?: string) =>
    new OAuth2Client({
      issuer,
      clientId,
      clientSecret,
      authMethod: clients.find((c) => c.clientId === clientId)?.tokenEndpointAuthMethod,
      fetch,
    });

  return { provider, fetch, client, codes };
}

/** Runs the authorize step as a logged-in user and returns the redirect back to the client. */
async function authorize(fetch: typeof globalThis.fetch, url: URL | string, user = "alice") {
  const res = await fetch(url, { headers: { cookie: `user=${user}` } });

  return { res, location: res.headers.get("location") ?? "" };
}

for (const alg of ["ES256", "RS256"] as const) {
  test(`${alg}: @tbdhdev/auth-oauth signs in, reads userinfo and refreshes`, async () => {
    const { fetch, client } = setup([await generateKey(alg, "k1")]);
    const web = client("web", "s3cret:+&");
    const { url, state, codeVerifier, nonce } = await web.authorize({ redirectUri, scopes: ["openid", "email"] });

    // Logged out: the authenticate hook's response goes back as-is.
    assert.equal((await fetch(url)).headers.get("location"), "http://localhost/login");

    const { location } = await authorize(fetch, url);
    const tokens = await web.callback(location, { redirectUri, state, codeVerifier, nonce });

    assert.equal(tokens.idTokenClaims?.sub, "alice");
    assert.equal(tokens.idTokenClaims?.email, "alice@example.com");
    assert.equal(tokens.idTokenClaims?.nonce, nonce);
    assert.deepEqual(tokens.scopes, ["openid", "email"]);

    const userinfo = await fetch(`${issuer}/userinfo`, { headers: { authorization: `Bearer ${tokens.accessToken}` } });

    assert.deepEqual(await userinfo.json(), { email: "alice@example.com", sub: "alice" });

    // The code is single-use.
    await assert.rejects(web.callback(location, { redirectUri, state, codeVerifier, nonce }), {
      code: "invalid_grant",
    });

    const refreshed = await web.refresh(tokens, { scopes: ["openid"] });

    assert.equal(refreshed.idTokenClaims?.sub, "alice");
    assert.equal(refreshed.idTokenClaims?.email, undefined);
    assert.notEqual(refreshed.refreshToken, tokens.refreshToken);

    // Refresh tokens rotate: the old one is spent.
    await assert.rejects(web.refresh(tokens.refreshToken!), { code: "invalid_grant" });

    // The rotated token keeps the original grant.
    assert.deepEqual((await web.refresh(refreshed.refreshToken!)).scopes, ["openid", "email"]);
  });
}

test("public and client_secret_post clients", async () => {
  const { fetch, client } = setup([await generateKey("ES256", "k1")]);

  for (const c of [client("spa"), client("post", "p")]) {
    const { url, state, codeVerifier, nonce } = await c.authorize({ redirectUri, scopes: ["openid"] });
    const { location } = await authorize(fetch, url, "bob");
    const tokens = await c.callback(location, { redirectUri, state, codeVerifier, nonce });

    assert.equal(tokens.idTokenClaims?.sub, "bob");
  }
});

test("discovery and JWKS publish every key without private parts", async () => {
  const { fetch } = setup([await generateKey("ES256", "new"), await generateKey("RS256", "old")]);
  const metadata = await (await fetch(`${issuer}/.well-known/openid-configuration`)).json();
  const { keys } = await (await fetch(`${issuer}/jwks`)).json();

  assert.equal(metadata.issuer, issuer);
  assert.deepEqual(metadata.id_token_signing_alg_values_supported, ["ES256", "RS256"]);
  assert.deepEqual(
    keys.map((k: JsonWebKey & { kid: string }) => [k.kid, k.alg, "d" in k]),
    [
      ["new", "ES256", false],
      ["old", "RS256", false],
    ],
  );
  assert.equal((await fetch("http://localhost/jwks")).status, 404);
});

test("authorize errors: no redirect for a bad client or redirect_uri", async () => {
  const { fetch } = setup([await generateKey("ES256", "k1")]);
  const good = { client_id: "web", redirect_uri: redirectUri, response_type: "code", scope: "openid", state: "xyz" };
  const pkce = { code_challenge: "a".repeat(43), code_challenge_method: "S256" };

  for (const params of [
    { ...good, ...pkce, client_id: "nope" },
    { ...good, ...pkce, redirect_uri: `${redirectUri}/evil` },
  ]) {
    const { res } = await authorize(fetch, authorizeUrl(params));

    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, "invalid_request");
  }

  for (const [params, error] of [
    [{ ...good, ...pkce, response_type: "token" }, "unsupported_response_type"],
    [{ ...good, ...pkce, scope: "openid admin" }, "invalid_scope"],
    [good, "invalid_request"],
    [{ ...good, ...pkce, code_challenge_method: "plain" }, "invalid_request"],
  ] as const) {
    const { res, location } = await authorize(fetch, authorizeUrl(params));
    const query = new URL(location).searchParams;

    assert.equal(res.status, 302);
    assert.equal(query.get("error"), error);
    assert.equal(query.get("state"), "xyz");
    assert.equal(query.get("iss"), issuer);
  }
});

test("token errors follow RFC 6749 §5.2", async () => {
  const { fetch, client, codes } = setup([await generateKey("ES256", "k1")]);

  const post = (body: Record<string, string>, headers: Record<string, string> = {}) =>
    fetch(`${issuer}/token`, { method: "POST", headers, body: new URLSearchParams(body) });

  const wrongSecret = await post({ grant_type: "authorization_code" }, basic("web", "wrong"));

  assert.equal(wrongSecret.status, 401);
  assert.equal(wrongSecret.headers.get("www-authenticate"), 'Basic realm="token"');
  assert.equal(wrongSecret.headers.get("cache-control"), "no-store");
  assert.equal((await wrongSecret.json()).error, "invalid_client");
  assert.equal((await post({ grant_type: "authorization_code" }, basic("blank", ""))).status, 401);

  // A confidential client must authenticate; a public client cannot use another's id.
  assert.equal((await post({ grant_type: "authorization_code", client_id: "web" })).status, 401);
  assert.equal((await post({ grant_type: "password" }, basic("web", "s3cret%3A%2B%26"))).status, 400);
  assert.equal(
    (await (await post({ grant_type: "password", client_id: "spa" })).json()).error,
    "unsupported_grant_type",
  );

  // A wrong verifier, an expired code, and an unknown code are all invalid_grant.
  const web = client("web", "s3cret:+&");
  const { url, state, nonce } = await web.authorize({ redirectUri, scopes: ["openid"] });
  const { location } = await authorize(fetch, url);
  const wrongVerifier = web.callback(location, { redirectUri, state, codeVerifier: "x".repeat(43), nonce });

  await assert.rejects(wrongVerifier, (error: OAuth2Error) => error.code === "invalid_grant" && error.status === 400);

  const second = await web.authorize({ redirectUri, scopes: ["openid"] });
  const secondLocation = (await authorize(fetch, second.url)).location;

  for (const code of codes.values()) code.expiresAt = 0;

  await assert.rejects(web.callback(secondLocation, { ...second, redirectUri }), { code: "invalid_grant" });

  // Narrowing is allowed, widening is not, and a refused refresh keeps the token usable.
  const third = await web.authorize({ redirectUri, scopes: ["openid"] });
  const tokens = await web.callback((await authorize(fetch, third.url)).location, { ...third, redirectUri });

  await assert.rejects(web.refresh(tokens, { scopes: ["openid", "email"] }), { code: "invalid_scope" });
  const latest = await web.refresh(tokens);

  assert.ok(latest.accessToken);

  // An empty scope keeps the original grant instead of dropping every scope.
  const refreshed = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: basic("web", "s3cret%3A%2B%26"),
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: latest.refreshToken!, scope: " " }),
  });

  assert.equal((await refreshed.json()).scope, "openid");
});

test("userinfo rejects missing, forged and non-openid tokens", async () => {
  const { fetch } = setup([await generateKey("ES256", "k1")]);
  const other = setup([await generateKey("ES256", "k1")]);
  const spa = other.client("spa");
  const { url, state, codeVerifier, nonce } = await spa.authorize({ redirectUri, scopes: ["openid"] });
  const forged = await spa.callback((await authorize(other.fetch, url)).location, {
    redirectUri,
    state,
    codeVerifier,
    nonce,
  });
  const userinfo = (headers: Record<string, string> = {}) => fetch(`${issuer}/userinfo`, { headers });

  const missing = await userinfo();

  assert.equal(missing.status, 401);
  assert.equal(missing.headers.get("www-authenticate"), "Bearer");

  // Same kid, different key: the signature fails.
  const invalid = await userinfo({ authorization: `Bearer ${forged.accessToken}` });

  assert.equal(invalid.status, 401);
  assert.equal(invalid.headers.get("www-authenticate"), 'Bearer error="invalid_token"');

  // A valid token re-spelled with base64 padding must not also verify.
  const valid = (token: string) => other.fetch(`${issuer}/userinfo`, { headers: { authorization: `Bearer ${token}` } });

  assert.equal((await valid(forged.accessToken)).status, 200);
  assert.equal((await valid(`${forged.accessToken}==`)).status, 401);

  const plain = setup([await generateKey("ES256", "k1")]);
  const noOpenid = plain.client("spa");
  const request = await noOpenid.authorize({ redirectUri, scopes: ["email"] });
  const tokens = await noOpenid.callback((await authorize(plain.fetch, request.url)).location, {
    ...request,
    redirectUri,
  });
  const res = await plain.fetch(`${issuer}/userinfo`, { headers: { authorization: `Bearer ${tokens.accessToken}` } });

  assert.equal(res.status, 403);
  assert.equal(tokens.idToken, undefined);
});

test("client_credentials: an access token only, within the client's scopes", async () => {
  const { client } = setup([await generateKey("ES256", "k1")]);
  const worker = client("worker", "w");
  const tokens = await worker.clientCredentials({ scopes: ["invoices:read"] });
  const claims = JSON.parse(Buffer.from(tokens.accessToken.split(".")[1]!, "base64url").toString());

  assert.deepEqual(tokens.scopes, ["invoices:read"]);
  assert.equal(tokens.refreshToken, undefined);
  assert.equal(tokens.idToken, undefined);
  assert.equal(claims.sub, "worker");
  assert.equal(claims.client_id, "worker");

  // No scope asks for every scope the client may get.
  assert.deepEqual((await worker.clientCredentials()).scopes, ["invoices:read", "invoices:write"]);

  for (const scopes of [["admin"], ["openid"]]) {
    await assert.rejects(worker.clientCredentials({ scopes }), { code: "invalid_scope" });
  }

  // Not registered for the grant, or not confidential.
  for (const other of [client("web", "s3cret:+&"), client("public-worker")]) {
    await assert.rejects(other.clientCredentials(), { code: "unauthorized_client" });
  }
});

test("revoke: refresh tokens only, and only by the client they were issued to", async () => {
  const { fetch, client } = setup([await generateKey("ES256", "k1")]);
  const web = client("web", "s3cret:+&");
  const { url, state, codeVerifier, nonce } = await web.authorize({ redirectUri, scopes: ["openid"] });
  const tokens = await web.callback((await authorize(fetch, url)).location, {
    redirectUri,
    state,
    codeVerifier,
    nonce,
  });

  // Another client's attempt fails and leaves the token usable.
  await assert.rejects(client("spa").revoke(tokens.refreshToken!), { code: "invalid_grant" });

  const { refreshToken } = await web.refresh(tokens);

  await assert.rejects(web.revoke(tokens.accessToken, "access_token"), { code: "unsupported_token_type" });
  await web.revoke(refreshToken!, "refresh_token");
  await assert.rejects(web.refresh(refreshToken!), { code: "invalid_grant" });

  // Revoking again, or an unknown token, still succeeds (RFC 7009 §2.2).
  await web.revoke(refreshToken!);
  await web.revoke("unknown");

  await assert.rejects(client("web", "wrong").revoke("unknown"), { code: "invalid_client" });

  const missing = await fetch(`${issuer}/revoke`, { method: "POST", headers: basic("web", "s3cret%3A%2B%26") });

  assert.equal((await missing.json()).error, "invalid_request");
});

test("rejects unsupported keys", async () => {
  const { privateKey } = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const ed = { ...(await crypto.subtle.exportKey("jwk", privateKey)), kid: "ed" };

  assert.throws(() => setup([ed]), /only ES256 and RS256/);
  assert.throws(() => setup([]), /At least one signing key/);
});
