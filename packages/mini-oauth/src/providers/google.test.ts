import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { GOOGLE_ISSUER, GoogleClient } from "./google.ts";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");

function jwt(claims: object): string {
  const data = `${encode({ alg: "RS256", kid: "g1" })}.${encode(claims)}`;

  return `${data}.${sign("sha256", Buffer.from(data), privateKey).toString("base64url")}`;
}

/** Stands in for Google's token and JWKS endpoints; returns `idToken` from the token endpoint. */
function fakeGoogle(idToken: () => string | undefined) {
  const requests: string[] = [];
  const fetch = async (input: RequestInfo | URL) => {
    const url = String(input);

    requests.push(url);

    if (url === "https://www.googleapis.com/oauth2/v3/certs") {
      return Response.json({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: "g1", alg: "RS256", use: "sig" }] });
    }

    if (url === "https://oauth2.googleapis.com/token") {
      return Response.json({ access_token: "ya29", expires_in: 3599, token_type: "Bearer", id_token: idToken() });
    }

    return new Response(null, { status: 404 });
  };

  return { fetch, requests };
}

const now = () => Math.floor(Date.now() / 1000);
const redirectUri = "https://app.test/callback";

test("authorize uses Google's endpoint, default scopes, offline access and hd", async () => {
  const google = new GoogleClient({ clientId: "app", clientSecret: "s", hostedDomain: "acme.com" });
  const { url, nonce } = await google.authorize({ redirectUri, offline: true });

  assert.equal(url.origin + url.pathname, "https://accounts.google.com/o/oauth2/v2/auth");
  const q = url.searchParams;

  assert.equal(q.get("scope"), "openid email profile");
  assert.equal(q.get("access_type"), "offline");
  assert.equal(q.get("prompt"), "consent");
  assert.equal(q.get("hd"), "acme.com");
  assert.equal(q.get("nonce"), nonce);
});

test("callback verifies Google id_tokens with either iss form, without discovery", async () => {
  let iss = "accounts.google.com";
  const { fetch, requests } = fakeGoogle(() =>
    jwt({
      iss,
      sub: "1234",
      aud: "app",
      iat: now(),
      exp: now() + 3600,
      nonce,
      email: "a@gmail.com",
      email_verified: true,
    }),
  );
  const google = new GoogleClient({ clientId: "app", clientSecret: "s", fetch });
  const { state, codeVerifier, nonce } = await google.authorize({ redirectUri });
  const callback = `${redirectUri}?code=4/0x&state=${state}&iss=${GOOGLE_ISSUER}`;

  const tokens = await google.callback(callback, { redirectUri, state, codeVerifier, nonce });

  assert.equal(tokens.idTokenClaims?.email, "a@gmail.com");

  iss = GOOGLE_ISSUER;
  await google.callback(callback, { redirectUri, state, codeVerifier, nonce });
  assert.ok(
    requests.every((url) => !url.includes(".well-known")),
    "no discovery requests",
  );
});

test("hostedDomain rejects accounts from other domains", async () => {
  let hd: string | undefined = "evil.com";
  const { fetch } = fakeGoogle(() =>
    jwt({ iss: GOOGLE_ISSUER, sub: "1", aud: "app", iat: now(), exp: now() + 60, hd }),
  );
  const google = new GoogleClient({ clientId: "app", clientSecret: "s", hostedDomain: "acme.com", fetch });
  const { state, codeVerifier } = await google.authorize({ redirectUri });
  const callback = `${redirectUri}?code=c&state=${state}`;

  // The id_token has no nonce here, so pass none: this test is about `hd`.
  await assert.rejects(google.callback(callback, { redirectUri, state, codeVerifier }), /acme\.com domain/);
  hd = undefined;
  await assert.rejects(google.callback(callback, { redirectUri, state, codeVerifier }), /acme\.com domain/);
  hd = "acme.com";
  const tokens = await google.callback(callback, { redirectUri, state, codeVerifier });

  assert.equal(tokens.idTokenClaims?.hd, "acme.com");
});

test("hostedDomain rejects a sign-in without an id_token", async () => {
  const { fetch } = fakeGoogle(() => undefined);
  const google = new GoogleClient({ clientId: "app", clientSecret: "s", hostedDomain: "acme.com", fetch });
  const { state, codeVerifier } = await google.authorize({ redirectUri, scopes: ["email"] });

  await assert.rejects(google.callback(`${redirectUri}?code=c&state=${state}`, { redirectUri, state, codeVerifier }), {
    code: "invalid_id_token",
  });
});

test("a public client (no secret) sends only its client_id", async () => {
  const bodies: URLSearchParams[] = [];
  const google = new GoogleClient({
    clientId: "app",
    fetch: async (_input, init) => {
      bodies.push(new URLSearchParams(String(init?.body)));

      return Response.json({ access_token: "ya29" });
    },
  });

  await google.refresh("rt");
  assert.equal(bodies[0]?.get("client_id"), "app");
  assert.equal(bodies[0]?.has("client_secret"), false);
});

test("hostedDomain is compared case-insensitively", async () => {
  const { fetch } = fakeGoogle(() => undefined);
  const google = new GoogleClient({ clientId: "app", hostedDomain: "ACME.com", fetch });
  const claims = await google.verifyIdToken(
    jwt({ iss: GOOGLE_ISSUER, sub: "1", aud: "app", iat: now(), exp: now() + 60, hd: "acme.com" }),
  );

  assert.equal(claims.hd, "acme.com");
});
