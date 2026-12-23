import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { createAuthFetch, createDPoP, OAuth2Client, OAuth2Error } from "./index.ts";

let issuer = "";
let last: { path: string; headers: IncomingMessage["headers"]; body: URLSearchParams } | undefined;
let ccCount = 0;

const server = createServer(async (req, res) => {
  let raw = "";

  for await (const chunk of req) raw += chunk;

  const body = new URLSearchParams(raw);
  const path = req.url ?? "";

  if (req.method === "POST") last = { path, headers: req.headers, body };

  const json = (status: number, data: unknown) => {
    res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(data));
  };

  if (path === "/.well-known/oauth-authorization-server") {
    return json(200, {
      issuer,
      authorization_endpoint: `${issuer}/authorize?tenant=a%20b`,
      token_endpoint: `${issuer}/token`,
      revocation_endpoint: `${issuer}/revoke`,
    });
  }

  // Wrong issuer, served at the OIDC location for issuer `${issuer}/evil`.
  if (path === "/evil/.well-known/openid-configuration") return json(200, { issuer });

  if (path === "/revoke") return res.writeHead(200).end();

  // Asks for a DPoP nonce until the proof carries the one it sent (RFC 9449 §8).
  if (path === "/dpop-token") {
    const proof = JSON.parse(Buffer.from(String(req.headers.dpop).split(".")[1]!, "base64url").toString());

    if (proof.nonce !== "n1") {
      res.setHeader("dpop-nonce", "n1");

      return json(400, { error: "use_dpop_nonce" });
    }

    return json(200, { access_token: "bound", token_type: "DPoP" });
  }

  if (path === "/api") {
    return req.headers.authorization === "Bearer stale"
      ? res.writeHead(401).end()
      : json(200, { auth: req.headers.authorization });
  }

  if (path === "/token") {
    switch (body.get("grant_type")) {
      case "authorization_code":
        return json(200, {
          access_token: "at1",
          token_type: "Bearer",
          expires_in: 3600,
          refresh_token: "rt1",
          scope: "read write",
        });
      case "refresh_token":
        if (body.get("refresh_token") === "bad")
          return json(400, { error: "invalid_grant", error_description: "expired" });

        return json(200, { access_token: "refreshed", token_type: "bearer", expires_in: "3600" });
      case "client_credentials":
        return json(200, { access_token: `cc${++ccCount}`, expires_in: 3600 });
    }
  }

  json(404, { error: "not_found" });
});

before(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => server.close());

const redirectUri = "https://app.test/callback";

test("authorization code flow with discovery, PKCE and Basic auth", async () => {
  const client = new OAuth2Client({ issuer, clientId: "my client", clientSecret: "s&cret" });
  const { url, state, codeVerifier } = await client.authorize({
    redirectUri,
    scopes: ["read", "write"],
    params: { prompt: "consent", state: "attacker" },
  });

  assert.equal(url.pathname, "/authorize");
  assert.ok(url.search.startsWith("?tenant=a%20b&"), "existing query kept verbatim");
  const q = url.searchParams;

  assert.equal(q.get("response_type"), "code");
  assert.equal(q.get("client_id"), "my client");
  assert.equal(q.get("state"), state);
  assert.equal(q.get("scope"), "read write");
  assert.equal(q.get("prompt"), "consent");
  assert.equal(q.get("code_challenge_method"), "S256");
  assert.equal(q.get("code_challenge"), createHash("sha256").update(codeVerifier).digest("base64url"));

  const tokens = await client.callback(`${redirectUri}?code=abc&state=${state}&iss=${issuer}`, {
    redirectUri,
    state,
    codeVerifier,
  });

  assert.equal(tokens.accessToken, "at1");
  assert.equal(tokens.refreshToken, "rt1");
  assert.deepEqual(tokens.scopes, ["read", "write"]);
  assert.ok(tokens.expiresAt && tokens.expiresAt.getTime() > Date.now());

  assert.equal(last?.headers.authorization, `Basic ${btoa("my+client:s%26cret")}`);
  assert.equal(last?.body.get("code_verifier"), codeVerifier);
  assert.equal(last?.body.get("redirect_uri"), redirectUri);
  assert.equal(last?.body.has("client_secret"), false);
});

test("callback rejects bad state, provider errors and mixed-up issuers", async () => {
  const client = new OAuth2Client({ issuer, clientId: "c" });
  const checks = { redirectUri, state: "s1", codeVerifier: "v" };

  await assert.rejects(client.callback(`${redirectUri}?code=x&state=s2`, checks), { code: "invalid_state" });
  // A missing session must not match a callback with an empty or absent state.
  await assert.rejects(client.callback(`${redirectUri}?code=x&state=`, { ...checks, state: "" }), {
    code: "invalid_state",
  });
  await assert.rejects(client.callback(`${redirectUri}?code=x`, { ...checks, state: null as unknown as string }), {
    code: "invalid_state",
  });
  await assert.rejects(client.callback(`${redirectUri}?code=x&state=s1`, { ...checks, codeVerifier: "" }), {
    code: "invalid_state",
  });
  await assert.rejects(client.callback(`${redirectUri}?error=access_denied&error_description=no&state=s1`, checks), {
    code: "access_denied",
    description: "no",
  });
  await assert.rejects(client.callback(`${redirectUri}?code=x&state=s1&iss=https://evil.test`, checks), {
    code: "invalid_issuer",
  });
});

test("discovery rejects metadata for another issuer", async () => {
  const client = new OAuth2Client({ issuer: `${issuer}/evil`, clientId: "c" });

  await assert.rejects(client.authorize({ redirectUri }), /is for issuer/);
});

test("refresh keeps the old refresh token and surfaces OAuth errors", async () => {
  const client = new OAuth2Client({ clientId: "c", tokenEndpoint: `${issuer}/token` });
  const tokens = await client.refresh("rt1");

  assert.equal(tokens.accessToken, "refreshed");
  assert.equal(tokens.refreshToken, "rt1");
  assert.equal(last?.body.get("client_id"), "c");

  // The server sent no `scope`: the old scopes stay, or the narrower ones that were asked for.
  const old = { accessToken: "at1", tokenType: "Bearer", refreshToken: "rt1", scopes: ["read", "write"], raw: {} };

  assert.deepEqual((await client.refresh(old)).scopes, ["read", "write"]);
  assert.deepEqual((await client.refresh(old, { scopes: ["read"] })).scopes, ["read"]);

  const error = await client.refresh("bad").catch((e: unknown) => e);

  assert.ok(error instanceof OAuth2Error);
  assert.equal(error.code, "invalid_grant");
  assert.equal(error.status, 400);
});

test("revoke with client_secret_post", async () => {
  const client = new OAuth2Client({ issuer, clientId: "c", clientSecret: "s", authMethod: "client_secret_post" });

  await client.revoke("rt1", "refresh_token");
  assert.equal(last?.path, "/revoke");
  assert.deepEqual(Object.fromEntries(last!.body), {
    token: "rt1",
    token_type_hint: "refresh_token",
    client_id: "c",
    client_secret: "s",
  });
});

test("createAuthFetch renews expired tokens and retries once on 401", async () => {
  const client = new OAuth2Client({ clientId: "c", tokenEndpoint: `${issuer}/token` });
  const stored: string[] = [];

  // Expired token with a refresh token: refreshed before the request.
  const refreshing = createAuthFetch({
    client,
    origins: [issuer],
    getNewToken: () => client.clientCredentials(),
    getStoredToken: () => ({
      accessToken: "old",
      tokenType: "Bearer",
      refreshToken: "rt1",
      expiresAt: new Date(0),
      raw: {},
    }),
    storeToken: (t) => void stored.push(t.accessToken),
  });
  const [a, b] = await Promise.all([refreshing(`${issuer}/api`), refreshing(`${issuer}/api`)]);

  assert.deepEqual(await a.json(), { auth: "Bearer refreshed" });
  assert.deepEqual(await b.json(), { auth: "Bearer refreshed" });
  assert.deepEqual(stored, ["refreshed"], "concurrent requests share one renewal");

  // Token the server no longer accepts: 401, then a new token and one retry.
  const retrying = createAuthFetch({
    client,
    origins: [issuer],
    getNewToken: () => client.clientCredentials(),
    getStoredToken: () => ({ accessToken: "stale", tokenType: "Bearer", raw: {} }),
  });
  const res = await retrying(`${issuer}/api`, { method: "POST", body: "payload" });

  assert.equal(res.status, 200);
  assert.match((await res.json()).auth, /^Bearer cc\d+$/);
  assert.equal(last?.path, "/api");
  assert.ok(last?.body.has("payload"), "retry resends the body");

  await assert.rejects(retrying("https://evil.test/api"), /not in `origins`/);
});

test("token requests refuse redirects instead of following them", async () => {
  const seen: string[] = [];
  const client = new OAuth2Client({
    clientId: "c",
    clientSecret: "s",
    tokenEndpoint: "https://as.test/token",
    fetch: async (input, init) => {
      seen.push(`${String(input)} ${init?.redirect}`);

      return new Response(null, { status: 307, headers: { location: "https://evil.test/token" } });
    },
  });

  await assert.rejects(client.refresh("rt"), { code: "invalid_response", status: 307 });
  assert.deepEqual(seen, ["https://as.test/token manual"], "only the original host was called");
});

test("refuses plain http outside localhost, and keeps the secret off `options`", async () => {
  const client = new OAuth2Client({ clientId: "c", clientSecret: "s", tokenEndpoint: "http://as.test/token" });

  await assert.rejects(client.refresh("rt"), /must use https/);
  assert.equal(JSON.stringify(client).includes('"s"'), false);

  const ftp = new OAuth2Client({ clientId: "c", tokenEndpoint: "ftp://localhost/token" });

  await assert.rejects(ftp.refresh("rt"), /must use https/);
});

test("createAuthFetch refuses redirects instead of following them", async () => {
  const seen: string[] = [];
  const authFetch = createAuthFetch({
    client: new OAuth2Client({ clientId: "c", tokenEndpoint: `${issuer}/token` }),
    origins: ["https://api.test"],
    getNewToken: () => Promise.reject(new Error("not used")),
    getStoredToken: () => ({ accessToken: "ok", tokenType: "Bearer", raw: {} }),
    fetch: async (input) => {
      const request = input as Request;

      seen.push(`${request.url} ${request.redirect}`);

      return new Response(null, { status: 307, headers: { location: "https://evil.test/api" } });
    },
  });

  await assert.rejects(authFetch("https://api.test/api"), { code: "invalid_response", status: 307 });
  assert.deepEqual(seen, ["https://api.test/api manual"], "only the allowed origin was called");
});

test("createAuthFetch retries loading stored tokens after a failed load", async () => {
  let loads = 0;
  const authFetch = createAuthFetch({
    client: new OAuth2Client({ clientId: "c", tokenEndpoint: `${issuer}/token` }),
    origins: [issuer],
    getNewToken: () => Promise.reject(new Error("not used")),
    getStoredToken: async () => {
      if (++loads === 1) throw new Error("storage down");

      return { accessToken: "ok", tokenType: "Bearer", raw: {} };
    },
  });

  await assert.rejects(authFetch(`${issuer}/api`), /storage down/);
  assert.deepEqual(await (await authFetch(`${issuer}/api`)).json(), { auth: "Bearer ok" });
});

test("createAuthFetch keeps renewed tokens when saving them fails", async () => {
  const sent: (string | null)[] = [];
  const authFetch = createAuthFetch({
    client: new OAuth2Client({
      clientId: "c",
      tokenEndpoint: "https://as.test/token",
      fetch: async (_input, init) => {
        sent.push(new URLSearchParams(String(init?.body)).get("refresh_token"));

        // Rotates: "rt1" works once.
        return sent.length === 1
          ? Response.json({ access_token: "new", refresh_token: "rt2", expires_in: 3600 })
          : Response.json({ error: "invalid_grant" }, { status: 400 });
      },
    }),
    origins: [issuer],
    getNewToken: () => Promise.reject(new Error("must sign in again")),
    getStoredToken: () => ({
      accessToken: "old",
      tokenType: "Bearer",
      refreshToken: "rt1",
      expiresAt: new Date(0),
      raw: {},
    }),
    storeToken: () => Promise.reject(new Error("storage down")),
  });

  await assert.rejects(authFetch(`${issuer}/api`), /storage down/);
  assert.deepEqual(await (await authFetch(`${issuer}/api`)).json(), { auth: "Bearer new" });
  assert.deepEqual(sent, ["rt1"], "the spent refresh token is not sent again");
});

test("discovery falls back to the OIDC location when the RFC 8414 one redirects", async () => {
  const client = new OAuth2Client({
    issuer: "https://as.test",
    clientId: "c",
    fetch: async (input) =>
      String(input) === "https://as.test/.well-known/openid-configuration"
        ? Response.json({ issuer: "https://as.test", token_endpoint: "https://as.test/token" })
        : new Response(null, { status: 302, headers: { location: "https://as.test/login" } }),
  });

  assert.equal((await client.discover()).token_endpoint, "https://as.test/token");
});

test("discovery releases the body of a candidate it skips", async () => {
  const missing = new Response("not here", { status: 404 });
  const client = new OAuth2Client({
    issuer: "https://as.test",
    clientId: "c",
    fetch: async (input) =>
      String(input) === "https://as.test/.well-known/openid-configuration"
        ? Response.json({ issuer: "https://as.test" })
        : missing,
  });

  await client.discover();
  assert.equal(missing.bodyUsed, true);
});

const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");

test("refresh rejects an id_token from a different issuer", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const now = Math.floor(Date.now() / 1000);
  const jwt = (iss: string) => {
    const data = `${encode({ alg: "RS256" })}.${encode({ iss, sub: "u", aud: "c", iat: now, exp: now + 60 })}`;

    return `${data}.${sign("sha256", Buffer.from(data), privateKey).toString("base64url")}`;
  };
  const client = new OAuth2Client({
    clientId: "c",
    tokenEndpoint: "https://as.test/token",
    jwksUri: "https://as.test/jwks",
    idTokenIssuers: ["https://a.test", "https://b.test"],
    fetch: async (input) =>
      String(input) === "https://as.test/jwks"
        ? Response.json({ keys: [publicKey.export({ format: "jwk" })] })
        : Response.json({ access_token: "at", id_token: jwt("https://b.test") }),
  });
  const old = {
    accessToken: "old",
    tokenType: "Bearer",
    refreshToken: "rt",
    idTokenClaims: { iss: "https://a.test", sub: "u", aud: "c", iat: now, exp: now + 60 },
    raw: {},
  };

  await assert.rejects(client.refresh(old), /different issuer/);
  assert.equal(
    (await client.refresh({ ...old, idTokenClaims: { ...old.idTokenClaims, iss: "https://b.test" } })).idTokenClaims
      ?.iss,
    "https://b.test",
  );

  // A check that declares no parameters is still a check, not an empty list.
  const any = new OAuth2Client({ ...client.options, idTokenIssuers: (...args) => args[0] === "https://b.test" });

  assert.equal((await any.refresh("rt")).idTokenClaims?.iss, "https://b.test");
});

test("createAuthFetch normalizes origins and accepts expiresAt restored from JSON", async () => {
  const authFetch = createAuthFetch({
    client: new OAuth2Client({ clientId: "c", tokenEndpoint: `${issuer}/token` }),
    origins: [`${issuer.toUpperCase()}/`],
    getNewToken: () => Promise.reject(new Error("not used")),
    getStoredToken: () => ({
      accessToken: "ok",
      tokenType: "Bearer",
      expiresAt: new Date(Date.now() + 3_600_000).toISOString() as unknown as Date,
      raw: {},
    }),
  });

  assert.deepEqual(await (await authFetch(`${issuer}/api`)).json(), { auth: "Bearer ok" });
});

test("DPoP: proofs on token requests, retried once with the server's nonce", async () => {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const client = new OAuth2Client({ clientId: "c", tokenEndpoint: `${issuer}/dpop-token`, dpop: createDPoP(keyPair) });
  const tokens = await client.clientCredentials();
  const [header, payload] = String(last?.headers.dpop)
    .split(".")
    .slice(0, 2)
    .map((part) => JSON.parse(Buffer.from(part, "base64url").toString()));

  assert.equal(tokens.tokenType, "DPoP");
  assert.equal(header.typ, "dpop+jwt");
  assert.equal(header.alg, "ES256");
  assert.equal("d" in header.jwk, false);
  assert.deepEqual([payload.htm, payload.htu, payload.nonce], ["POST", `${issuer}/dpop-token`, "n1"]);

  const rsa = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );

  assert.throws(() => createDPoP(rsa), /P-256/);
});

test("authorize and logoutUrl refuse endpoints that are not https", async () => {
  for (const endpoint of ["http://as.test/x", "javascript:alert(1)//"]) {
    const client = new OAuth2Client({
      issuer: "https://as.test",
      clientId: "c",
      fetch: async () =>
        Response.json({ issuer: "https://as.test", authorization_endpoint: endpoint, end_session_endpoint: endpoint }),
    });

    await assert.rejects(client.authorize({ redirectUri }), /must use https/);
    await assert.rejects(client.logoutUrl(), /must use https/);
  }
});

test("requests carry a timeout, and pollDeviceToken's signal cancels a poll in flight", { timeout: 5000 }, async () => {
  const signals: (AbortSignal | null | undefined)[] = [];
  const polled = Promise.withResolvers<void>();
  const client = new OAuth2Client({
    clientId: "c",
    tokenEndpoint: "https://as.test/token",
    // Answers client_credentials; hangs on a device poll until it is aborted.
    fetch: (_input, init) => {
      signals.push(init?.signal);

      if (String(init?.body).includes("client_credentials")) {
        return Promise.resolve(Response.json({ access_token: "at" }));
      }

      polled.resolve();

      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason));
      });
    },
  });

  await client.clientCredentials();
  assert.ok(signals[0] instanceof AbortSignal);

  const controller = new AbortController();
  const device = { deviceCode: "d", userCode: "u", verificationUri: "https://as.test/device" };
  const poll = client.pollDeviceToken(
    { ...device, expiresAt: new Date(Date.now() + 60_000), interval: 0.001 },
    { signal: controller.signal },
  );

  await polled.promise;
  controller.abort(new Error("user gave up"));
  await assert.rejects(poll, /user gave up/);
});

/** A POST whose body reports when it is cancelled. Reading it gives "payload". */
function streamed(url: string) {
  const cancelled = Promise.withResolvers<void>();
  const body = new ReadableStream({
    pull: (controller) => controller.enqueue(new TextEncoder().encode("payload")),
    cancel: () => cancelled.resolve(),
  });

  return {
    request: new Request(url, { method: "POST", body, duplex: "half" } as RequestInit),
    cancelled: cancelled.promise,
  };
}

test("createAuthFetch releases the body's copy when a request or a renewal fails", { timeout: 5000 }, async () => {
  const tokens = { accessToken: "at", tokenType: "Bearer", raw: {} };

  // Cancelling the sent copy, as a failed fetch does, reaches the source only once the unsent one is released too.
  for (const answer of [
    async (request: Request): Promise<Response> => {
      await Promise.race([request.body?.cancel(), new Promise((resolve) => setTimeout(resolve, 5))]);

      throw new Error("network down");
    },
    async (request: Request): Promise<Response> => {
      await Promise.race([request.body?.cancel(), new Promise((resolve) => setTimeout(resolve, 5))]);

      return new Response(null, { status: 401 });
    },
  ]) {
    const { request, cancelled } = streamed("https://api.test/things");
    const authFetch = createAuthFetch({
      client: new OAuth2Client({ clientId: "c" }),
      origins: ["https://api.test"],
      getNewToken: () => Promise.reject(new Error("network down")),
      getStoredToken: () => tokens,
      fetch: (input) => answer(input as Request),
    });

    await assert.rejects(authFetch(request), /network down/);
    await cancelled;
  }
});

test("createAuthFetch refuses to send a DPoP-bound token as Bearer", async () => {
  let sent = 0;
  const authFetch = createAuthFetch({
    client: new OAuth2Client({ clientId: "c" }),
    origins: ["https://api.test"],
    getNewToken: () => Promise.reject(new Error("not used")),
    getStoredToken: () => ({ accessToken: "bound", tokenType: "DPoP", raw: {} }),
    fetch: async () => {
      sent++;

      return new Response();
    },
  });

  await assert.rejects(authFetch("https://api.test/things"), /DPoP-bound/);
  assert.equal(sent, 0);
});

test("createAuthFetch answers a DPoP nonce challenge, then renews a token the API still refuses", async () => {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const seen: string[] = [];
  const authFetch = createAuthFetch({
    client: new OAuth2Client({ clientId: "c", dpop: createDPoP(keyPair) }),
    origins: ["https://api.test"],
    getNewToken: async () => ({ accessToken: "new", tokenType: "DPoP", raw: {} }),
    getStoredToken: () => ({ accessToken: "revoked", tokenType: "DPoP", raw: {} }),
    fetch: async (input) => {
      const request = input as Request;
      const [, token] = request.headers.get("authorization")!.split(" ");
      const { nonce } = JSON.parse(Buffer.from(request.headers.get("dpop")!.split(".")[1]!, "base64url").toString());

      seen.push(`${token} ${nonce} ${await request.text()}`);

      if (nonce !== "n1") {
        const headers = { "www-authenticate": 'DPoP error="use_dpop_nonce"', "dpop-nonce": "n1" };

        return new Response(null, { status: 401, headers });
      }

      return new Response(null, { status: token === "new" ? 200 : 401 });
    },
  });

  assert.equal((await authFetch("https://api.test/things", { method: "POST", body: "payload" })).status, 200);
  assert.deepEqual(seen, ["revoked undefined payload", "revoked n1 payload", "new n1 payload"]);
});
