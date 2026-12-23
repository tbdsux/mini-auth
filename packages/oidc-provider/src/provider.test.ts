import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
// The client under test is @tbdhdev/auth-oauth's source, so this needs no build of it.
import { createAuthFetch, createDPoP, OAuth2Client, OAuth2Error } from "../../oauth/src/index.ts";
import {
  type AuthorizationCode,
  type Client,
  type DeviceCode,
  type Grant,
  type LogoutContext,
  OidcProvider,
  type PushedRequest,
  type SigningJwk,
} from "./index.ts";

const issuer = "http://localhost/oidc";
const redirectUri = "http://localhost/callback";

const signedOut = "http://localhost/signed-out";

const clients: Client[] = [
  { clientId: "web", clientSecret: "s3cret:+&", redirectUris: [redirectUri], postLogoutRedirectUris: [signedOut] },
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
  // A CLI: public, signs in with the device flow.
  { clientId: "cli", redirectUris: [], deviceAuthorization: true },
  // Its secret, "hashed-secret", is stored only as a hash.
  {
    clientId: "hashed",
    clientSecretHash: createHash("sha256").update("hashed-secret").digest("base64url"),
    redirectUris: [],
    clientCredentialsScopes: ["invoices:read"],
  },
  // An unset env var, hashed: still an empty secret, which must never authenticate.
  { clientId: "blank-hash", clientSecretHash: createHash("sha256").update("").digest("base64url"), redirectUris: [] },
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
  const devices = new Map<string, DeviceCode>();
  const pushed = new Map<string, PushedRequest>();
  const logouts: LogoutContext[] = [];
  const authenticated: URLSearchParams[] = [];

  const provider = new OidcProvider({
    issuer,
    keys,
    store: {
      getClient: (id) => clients.find((c) => c.clientId === id),
      saveCode: (id, code) => void codes.set(id, code),
      takeCode: (id) => take(codes, id),
      saveRefreshToken: (id, grant) => void refreshTokens.set(id, grant),
      takeRefreshToken: (id) => take(refreshTokens, id),
      saveDeviceCode: (id, code) => void devices.set(id, code),
      getDeviceCode: (id) => devices.get(id),
      takeDeviceCode: (id) => take(devices, id),
      savePushedRequest: (id, request) => void pushed.set(id, request),
      getPushedRequest: (id) => pushed.get(id),
      deletePushedRequest: (id) => void pushed.delete(id),
    },
    deviceVerificationUri: "http://localhost/device",
    logout: (_request, context) => {
      logouts.push(context);

      return context.redirectUri ? Response.redirect(context.redirectUri, 302) : new Response("Signed out");
    },
    authenticate: (request, { params }) => {
      authenticated.push(params);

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

  return { provider, fetch, client, codes, devices, pushed, logouts, authenticated };
}

/** Runs the authorize step as a logged-in user and returns the redirect back to the client. */
async function authorize(fetch: typeof globalThis.fetch, url: URL | string, user = "alice") {
  const res = await fetch(url, { headers: { cookie: `user=${user}` } });

  return { res, location: res.headers.get("location") ?? "" };
}

/** Signs alice in to `c` and returns its tokens. */
async function signIn(fetch: typeof globalThis.fetch, c: OAuth2Client, scopes = ["openid"]) {
  const { url, state, codeVerifier, nonce } = await c.authorize({ redirectUri, scopes });

  return c.callback((await authorize(fetch, url)).location, { redirectUri, state, codeVerifier, nonce });
}

function encode(value: object): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function payloadOf(jwt: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString());
}

function ecKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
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

test("a refresh that fails while issuing keeps the refresh token usable", async () => {
  const { provider, fetch, client } = setup([await generateKey("ES256", "k1")]);
  const web = client("web", "s3cret:+&");
  const tokens = await signIn(fetch, web);
  const { claims } = provider.options;

  provider.options.claims = () => {
    throw new Error("database down");
  };

  await assert.rejects(web.refresh(tokens), /database down/);

  provider.options.claims = claims;

  assert.ok((await web.refresh(tokens)).accessToken);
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

test("a client's secret can be stored as its SHA-256", async () => {
  const { fetch, client } = setup([await generateKey("ES256", "k1")]);

  assert.ok((await client("hashed", "hashed-secret").clientCredentials()).accessToken);
  await assert.rejects(client("hashed", "wrong").clientCredentials(), { code: "invalid_client" });

  // The hash itself is not a secret, and a client with one is confidential.
  const { clientSecretHash } = clients.find((c) => c.clientId === "hashed")!;

  await assert.rejects(client("hashed", clientSecretHash).clientCredentials(), { code: "invalid_client" });
  await assert.rejects(client("hashed").clientCredentials(), { code: "invalid_client" });

  const blank = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: basic("blank-hash", ""),
    body: new URLSearchParams({ grant_type: "client_credentials" }),
  });

  assert.equal((await blank.json()).error, "invalid_client");
});

test("an empty nonce counts as left out", async () => {
  const { fetch, client } = setup([await generateKey("ES256", "k1")]);
  const web = client("web", "s3cret:+&");
  const { url, state, codeVerifier } = await web.authorize({ redirectUri, scopes: ["openid"], nonce: false });

  url.searchParams.set("nonce", "");

  const { location } = await authorize(fetch, url);
  const tokens = await web.callback(location, { redirectUri, state, codeVerifier });

  assert.equal("nonce" in tokens.idTokenClaims!, false);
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

const authenticate = () => ({ sub: "alice" });

test("optional endpoints are served only when set up", async () => {
  const [key] = [await generateKey("ES256", "k1")];
  const store = {
    getClient: () => undefined,
    saveCode: () => {},
    takeCode: () => undefined,
    saveRefreshToken: () => {},
    takeRefreshToken: () => undefined,
  };
  const plain = new OidcProvider({ issuer, keys: [key!], store, authenticate });
  const metadata = plain.metadata();

  for (const name of [
    "device_authorization_endpoint",
    "pushed_authorization_request_endpoint",
    "end_session_endpoint",
  ]) {
    assert.equal(name in metadata, false);
  }

  for (const route of ["/device_authorization", "/par", "/logout"]) {
    assert.equal((await plain.handle(new Request(`${issuer}${route}`, { method: "POST" }))).status, 404);
  }

  assert.equal(setup([key!]).provider.metadata().device_authorization_endpoint, `${issuer}/device_authorization`);

  // The device flow fails fast on a store that cannot hold device codes.
  assert.throws(
    () =>
      new OidcProvider({ issuer, keys: [key!], store, authenticate, deviceVerificationUri: "http://localhost/device" }),
    /saveDeviceCode/,
  );
});

test("device flow: the user approves on the verification page and the device gets tokens", async () => {
  const { provider, fetch, client } = setup([await generateKey("ES256", "k1")]);
  const cli = client("cli");
  const auth = await cli.deviceAuthorization({ scopes: ["openid", "email"] });

  assert.match(auth.userCode, /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/);
  assert.equal(auth.verificationUri, "http://localhost/device");
  assert.equal(auth.verificationUriComplete, `http://localhost/device?user_code=${auth.userCode}`);
  assert.equal(auth.interval, 5);

  // Typed in lower case without the dash, the code still finds the request.
  const typed = auth.userCode.toLowerCase().replace("-", "");
  const pending = await provider.deviceRequest(typed);

  assert.equal(pending?.client.clientId, "cli");
  assert.deepEqual(pending?.scopes, ["openid", "email"]);

  const poll = await fetch(`${issuer}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: auth.deviceCode,
      client_id: "cli",
    }),
  });

  assert.equal((await poll.json()).error, "authorization_pending");

  // The device keeps polling while the user approves.
  const polling = cli.pollDeviceToken({ ...auth, interval: 0.01 });

  setTimeout(() => void provider.approveDevice(typed, { sub: "alice" }), 30);

  const tokens = await polling;

  assert.equal(tokens.idTokenClaims?.sub, "alice");
  assert.equal(tokens.idTokenClaims?.email, "alice@example.com");
  assert.ok(tokens.refreshToken);

  // Redeemed: the page no longer finds it, and the device code works only once.
  assert.equal(await provider.deviceRequest(typed), undefined);
  assert.equal(await provider.approveDevice(typed, { sub: "bob" }), false);
  await assert.rejects(cli.pollDeviceToken({ ...auth, interval: 0 }), { code: "invalid_grant" });
});

test("device flow errors: denied, expired, another client, and clients without the grant", async () => {
  const { provider, client, devices } = setup([await generateKey("ES256", "k1")]);
  const cli = client("cli");
  const denied = await cli.deviceAuthorization();

  assert.equal(await provider.denyDevice(denied.userCode), true);
  await assert.rejects(cli.pollDeviceToken({ ...denied, interval: 0 }), { code: "access_denied" });

  // Only the client that started it may poll with a device code.
  const other = await cli.deviceAuthorization();

  await provider.approveDevice(other.userCode, { sub: "alice" });
  await assert.rejects(client("spa").pollDeviceToken({ ...other, interval: 0 }), { code: "invalid_grant" });

  const expired = await cli.deviceAuthorization();

  for (const record of devices.values()) record.expiresAt = 0;

  assert.equal(await provider.approveDevice(expired.userCode, { sub: "alice" }), false);
  await assert.rejects(cli.pollDeviceToken({ ...expired, interval: 0 }), { code: "expired_token" });

  await assert.rejects(client("web", "s3cret:+&").deviceAuthorization(), { code: "unauthorized_client" });
  await assert.rejects(cli.deviceAuthorization({ scopes: ["admin"] }), { code: "invalid_scope" });

  // An abort stops the polling.
  const controller = new AbortController();
  const polling = cli.pollDeviceToken(await cli.deviceAuthorization(), { signal: controller.signal });

  controller.abort();
  await assert.rejects(polling, { name: "AbortError" });
});

test("logout: checks the hint and post_logout_redirect_uri, then calls the hook", async () => {
  const { fetch, client, logouts } = setup([await generateKey("ES256", "k1")]);
  const web = client("web", "s3cret:+&");
  const tokens = await signIn(fetch, web);
  const url = await web.logoutUrl({ idTokenHint: tokens.idToken, postLogoutRedirectUri: signedOut, state: "s1" });

  assert.equal(`${url.origin}${url.pathname}`, `${issuer}/logout`);
  assert.equal((await fetch(url)).headers.get("location"), `${signedOut}?state=s1`);
  assert.equal(logouts.at(-1)?.sub, "alice");
  assert.equal(logouts.at(-1)?.client?.clientId, "web");

  // POST works too, and the client comes from the hint.
  await fetch(`${issuer}/logout`, { method: "POST", body: new URLSearchParams({ id_token_hint: tokens.idToken! }) });
  assert.deepEqual([logouts.at(-1)?.sub, logouts.at(-1)?.client?.clientId], ["alice", "web"]);

  // Without a hint the hook still runs, with no sub: it should ask the user before signing them out.
  assert.equal(await (await fetch(`${issuer}/logout`)).text(), "Signed out");
  assert.deepEqual(logouts.at(-1), { client: undefined, sub: undefined, redirectUri: undefined });

  const calls = logouts.length;

  for (const params of [
    { client_id: "web", post_logout_redirect_uri: "http://evil.example/" },
    { post_logout_redirect_uri: signedOut },
    { id_token_hint: `${tokens.idToken!.slice(0, -4)}AAAA` },
    { id_token_hint: tokens.accessToken },
    { id_token_hint: tokens.idToken!, client_id: "spa" },
    { client_id: "nope" },
  ] as Record<string, string>[]) {
    const res = await fetch(`${issuer}/logout?${new URLSearchParams(params)}`);

    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, "invalid_request");
  }

  assert.equal(logouts.length, calls);
});

test("introspect: confidential clients learn whether an access token is active", async () => {
  const { fetch, client } = setup([await generateKey("ES256", "k1")]);
  const tokens = await signIn(fetch, client("web", "s3cret:+&"), ["openid", "email"]);
  const worker = client("worker", "w");
  const info = await worker.introspect(tokens.accessToken);

  assert.equal(info.active, true);
  assert.equal(info.sub, "alice");
  assert.equal(info.client_id, "web");
  assert.equal(info.scope, "openid email");
  assert.equal(info.token_type, "Bearer");

  // Refresh tokens and garbage are inactive, with nothing else said.
  assert.deepEqual(await worker.introspect(tokens.refreshToken!, "refresh_token"), { active: false });
  assert.deepEqual(await worker.introspect("garbage"), { active: false });

  await assert.rejects(client("spa").introspect(tokens.accessToken), { code: "invalid_client" });
});

test("PAR: the authorization URL carries only client_id and request_uri", async () => {
  const { fetch, client, pushed } = setup([await generateKey("ES256", "k1")]);

  for (const c of [client("web", "s3cret:+&"), client("post", "p")]) {
    const { url, state, codeVerifier, nonce } = await c.authorize({ redirectUri, scopes: ["openid"], par: true });

    assert.deepEqual([...url.searchParams.keys()], ["client_id", "request_uri"]);

    // client_secret_post's secret authenticated the push and was not stored with the request.
    assert.equal(pushed.size, 1);

    for (const { params } of pushed.values()) assert.equal(new URLSearchParams(params).has("client_secret"), false);

    // A trip through the login page leaves the request_uri usable.
    await fetch(url);

    const tokens = await c.callback((await authorize(fetch, url)).location, {
      redirectUri,
      state,
      codeVerifier,
      nonce,
    });

    assert.equal(tokens.idTokenClaims?.nonce, nonce);

    // It led to a code, so it is spent.
    const { res } = await authorize(fetch, url);

    assert.equal((await res.json()).error, "invalid_request_uri");
  }

  // A request_uri works only for the client that pushed it, and only until it expires.
  const web = client("web", "s3cret:+&");
  const { url } = await web.authorize({ redirectUri, par: true });
  const stolen = new URL(url);

  stolen.searchParams.set("client_id", "spa");

  for (const attempt of [stolen, url]) {
    if (attempt === url) for (const request of pushed.values()) request.expiresAt = 0;

    const { res } = await authorize(fetch, attempt);

    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, "invalid_request_uri");
  }

  // A bad request fails at the push, as an error the client sees, not a redirect.
  await assert.rejects(web.authorize({ redirectUri, scopes: ["admin"], par: true }), { code: "invalid_scope" });
  await assert.rejects(web.authorize({ redirectUri: `${redirectUri}/evil`, par: true }), { code: "invalid_request" });
});

test("authenticate gets the request's parameters from the query, a form body or a pushed request", async () => {
  const { fetch, client, authenticated } = setup([await generateKey("ES256", "k1")]);
  const web = client("web", "s3cret:+&");
  const params = { prompt: "login", login_hint: "alice@example.com" };
  const direct = await web.authorize({ redirectUri, params });
  const pushed = await web.authorize({ redirectUri, params, par: true });

  await fetch(direct.url);
  await fetch(`${issuer}/authorize`, { method: "POST", body: direct.url.searchParams });
  await fetch(pushed.url);

  assert.deepEqual(
    authenticated.map((query) => [query.get("prompt"), query.get("login_hint"), query.get("state")]),
    [direct, direct, pushed].map(({ state }) => ["login", "alice@example.com", state]),
  );
});

test("DPoP: tokens bound to the client's key work only with proofs from it", async () => {
  const { fetch, provider, client } = setup([await generateKey("ES256", "k1")]);
  const keyPair = await ecKeyPair();
  const dpop = createDPoP(keyPair);
  const spa = new OAuth2Client({ issuer, clientId: "spa", fetch, dpop });
  const tokens = await signIn(fetch, spa);
  const cnf = payloadOf(tokens.accessToken).cnf as { jkt: string };

  assert.equal(tokens.tokenType, "DPoP");
  assert.match(cnf.jkt, /^[\w-]{43}$/);

  // createAuthFetch sends it with a fresh proof; as a plain Bearer token it is refused.
  const api = createAuthFetch({ client: spa, origins: [issuer], getNewToken: async () => tokens, fetch });

  assert.equal((await api(`${issuer}/userinfo`)).status, 200);

  const userinfo = (headers: Record<string, string>) => fetch(`${issuer}/userinfo`, { headers });
  const bearer = await userinfo({ authorization: `Bearer ${tokens.accessToken}` });

  assert.equal(bearer.status, 401);

  // A proof for another URL, from another key, or without the token's hash does not count.
  const other = createDPoP(await ecKeyPair());

  for (const proof of [
    await dpop.proof("GET", `${issuer}/jwks`, tokens.accessToken),
    await other.proof("GET", `${issuer}/userinfo`, tokens.accessToken),
    await dpop.proof("GET", `${issuer}/userinfo`),
  ]) {
    const res = await userinfo({ authorization: `DPoP ${tokens.accessToken}`, dpop: proof });

    assert.equal(res.status, 401);
    assert.equal(res.headers.get("www-authenticate"), 'DPoP error="invalid_token"');
  }

  // A public client's refresh token is bound too: another key, or none, cannot use it.
  await assert.rejects(new OAuth2Client({ issuer, clientId: "spa", fetch, dpop: other }).refresh(tokens), {
    code: "invalid_grant",
  });
  await assert.rejects(client("spa").refresh(tokens), { code: "invalid_grant" });

  const refreshed = await spa.refresh(tokens);

  assert.equal(refreshed.tokenType, "DPoP");

  // Your own APIs check it with verifyAccessToken, and introspection reports the binding.
  const apiUrl = "http://localhost/api/things";
  const request = new Request(apiUrl, {
    headers: {
      authorization: `DPoP ${refreshed.accessToken}`,
      dpop: await dpop.proof("GET", apiUrl, refreshed.accessToken),
    },
  });

  assert.equal((await provider.verifyAccessToken(request))?.sub, "alice");
  assert.equal((await client("worker", "w").introspect(refreshed.accessToken)).token_type, "DPoP");

  const bad = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { dpop: "not.a.jwt" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshed.refreshToken!,
      client_id: "spa",
    }),
  });

  assert.equal((await bad.json()).error, "invalid_dpop_proof");
});

test("DPoP proofs with a crit header, or an iat or htu of another type, are refused", async () => {
  const { fetch } = setup([await generateKey("ES256", "k1")]);
  const { privateKey, publicKey } = await ecKeyPair();
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", publicKey);
  const iat = Math.floor(Date.now() / 1000);

  const request = async (header: object, claims: object) => {
    const data = `${encode({ typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y }, ...header })}.${encode({ jti: "j", htm: "POST", htu: `${issuer}/token`, iat, ...claims })}`;
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, Buffer.from(data));
    const res = await fetch(`${issuer}/token`, {
      method: "POST",
      headers: { ...basic("worker", "w"), dpop: `${data}.${Buffer.from(signature).toString("base64url")}` },
      body: new URLSearchParams({ grant_type: "client_credentials" }),
    });

    return (await res.json()) as { error?: string; token_type?: string };
  };

  assert.equal((await request({}, {})).token_type, "DPoP");
  // RFC 9449 §4.3: the query and fragment are ignored, not refused.
  assert.equal((await request({}, { htu: `${issuer}/token?a=b#c` })).token_type, "DPoP");

  for (const [header, claims] of [
    [{ crit: ["exp"] }, {}],
    [{}, { iat: String(iat) }],
    [{}, { htu: [`${issuer}/token`] }],
  ] as const) {
    assert.equal((await request(header, claims)).error, "invalid_dpop_proof");
  }
});
