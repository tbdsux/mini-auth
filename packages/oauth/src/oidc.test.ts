import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { OAuth2Client, type OAuth2Tokens } from "./index.ts";

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const ed = generateKeyPairSync("ed25519");
const publicJwk = (key: KeyObject, kid: string) => ({ ...key.export({ format: "jwk" }), kid });

let issuer = "";
let keys = [publicJwk(rsa.publicKey, "rsa"), publicJwk(ec.publicKey, "ec"), publicJwk(ed.publicKey, "ed")];
let idToken: string | undefined;

const server = createServer(async (req, res) => {
  for await (const _ of req);

  const json = (status: number, data: unknown) => {
    res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(data));
  };

  // Only the OIDC location exists, so discovery must fall back to it.
  if (req.url === "/.well-known/openid-configuration") {
    return json(200, {
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      jwks_uri: `${issuer}/jwks`,
    });
  }

  if (req.url === "/jwks") return json(200, { keys });

  if (req.url === "/token") return json(200, { access_token: "at", refresh_token: "rt", id_token: idToken });

  json(404, { error: "not_found" });
});

before(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => server.close());

const now = () => Math.floor(Date.now() / 1000);
const claims = (extra: object = {}) => ({
  iss: issuer,
  sub: "user-1",
  aud: "app",
  iat: now(),
  exp: now() + 300,
  ...extra,
});
const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");

function jwt(payload: object, { alg = "RS256", kid = "rsa", key = rsa.privateKey } = {}) {
  const data = `${encode({ alg, kid, typ: "JWT" })}.${encode(payload)}`;
  const signature = sign(alg.startsWith("Ed") ? null : "sha256", Buffer.from(data), { key, dsaEncoding: "ieee-p1363" });

  return `${data}.${signature.toString("base64url")}`;
}

const redirectUri = "https://app.test/callback";

test("openid flow sends a nonce and verifies the id_token", async () => {
  const client = new OAuth2Client({ issuer, clientId: "app" });
  const { url, state, codeVerifier, nonce } = await client.authorize({
    redirectUri,
    scopes: ["openid"],
    params: { nonce: "mine" },
  });

  assert.ok(nonce);
  assert.equal(url.searchParams.get("nonce"), nonce);

  idToken = jwt(claims({ nonce }));
  const callback = `${redirectUri}?code=c&state=${state}`;
  const tokens = await client.callback(callback, { redirectUri, state, codeVerifier, nonce });

  assert.equal(tokens.idToken, idToken);
  assert.equal(tokens.idTokenClaims?.sub, "user-1");

  idToken = undefined;
  await assert.rejects(client.callback(callback, { redirectUri, state, codeVerifier, nonce }), /no id_token/);
});

test("rejects id_tokens that fail any check", async () => {
  const client = new OAuth2Client({ issuer, clientId: "app" });
  const valid = jwt(claims());
  const [header, , signature] = valid.split(".");
  const cases: [string, string, { nonce?: string }?][] = [
    ["wrong nonce", jwt(claims({ nonce: "a" })), { nonce: "b" }],
    ["missing nonce", jwt(claims()), { nonce: "b" }],
    ["other audience", jwt(claims({ aud: ["other"] }))],
    ["other azp", jwt(claims({ aud: ["app", "other"], azp: "other" }))],
    ["several audiences, no azp", jwt(claims({ aud: ["app", "other"] }))],
    ["other issuer", jwt(claims({ iss: "https://evil.test" }))],
    ["expired", jwt(claims({ exp: now() - 120 }))],
    ["not yet valid", jwt(claims({ nbf: now() + 120 }))],
    ["issued in the future", jwt(claims({ iat: now() + 120 }))],
    ["no sub", jwt(claims({ sub: "" }))],
    ["tampered payload", `${header}.${encode(claims({ sub: "admin" }))}.${signature}`],
    ["alg none", `${encode({ alg: "none" })}.${encode(claims())}.`],
    ["HMAC alg", `${encode({ alg: "HS256", kid: "rsa" })}.${encode(claims())}.${signature}`],
    ["unknown kid", jwt(claims(), { kid: "nope" })],
    ["key for another alg", jwt(claims(), { kid: "ec" })],
    ["garbage", "not.a.jwt"],
    ["crit header", `${encode({ alg: "RS256", kid: "rsa", crit: ["x"] })}.${encode(claims())}.${signature}`],
    ["padded signature", `${valid}=`],
  ];

  for (const [name, token, options] of cases) {
    await assert.rejects(client.verifyIdToken(token, options), { code: "invalid_id_token" }, name);
  }
});

test("accepts ES256 and EdDSA, and picks up rotated keys at most once a minute", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });

  const client = new OAuth2Client({ issuer, clientId: "app" });

  await client.verifyIdToken(jwt(claims(), { alg: "ES256", kid: "ec", key: ec.privateKey }));
  await client.verifyIdToken(jwt(claims(), { alg: "EdDSA", kid: "ed", key: ed.privateKey }));

  const rotated = generateKeyPairSync("rsa", { modulusLength: 2048 });

  keys = [...keys, publicJwk(rotated.publicKey, "rsa2")];
  const token = jwt(claims({ sub: "user-2" }), { kid: "rsa2", key: rotated.privateKey });

  await assert.rejects(client.verifyIdToken(token), /key is unknown/, "no refetch right after a fetch");
  t.mock.timers.tick(61_000);
  const result = await client.verifyIdToken(token);

  assert.equal(result.sub, "user-2");
});

test("matches Ed25519 tokens to EdDSA keys and skips malformed key entries", async (t) => {
  const original = keys;

  t.after(() => {
    keys = original;
  });

  keys = [
    null,
    { kid: "ed", key_ops: {} },
    { ...publicJwk(ed.publicKey, "ed"), alg: "EdDSA" },
  ] as unknown as typeof keys;
  const client = new OAuth2Client({ issuer, clientId: "app" });
  const token = jwt(claims(), { alg: "Ed25519", kid: "ed", key: ed.privateKey });

  assert.equal((await client.verifyIdToken(token)).sub, "user-1");
});

test("picks up keys rotated under the same kid", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });

  const original = keys;

  t.after(() => {
    keys = original;
  });

  const client = new OAuth2Client({ issuer, clientId: "app" });

  await client.verifyIdToken(jwt(claims()));

  const rotated = generateKeyPairSync("rsa", { modulusLength: 2048 });

  keys = [publicJwk(rotated.publicKey, "rsa"), ...keys.filter((k) => k.kid !== "rsa")];
  const token = jwt(claims({ sub: "user-3" }), { key: rotated.privateKey });

  await assert.rejects(client.verifyIdToken(token), /key is unknown/, "no refetch right after a fetch");
  t.mock.timers.tick(61_000);
  assert.equal((await client.verifyIdToken(token)).sub, "user-3");
});

test("refresh verifies a new id_token for the same user, or keeps the old one", async () => {
  const client = new OAuth2Client({ issuer, clientId: "app" });
  const oldIdToken = jwt(claims());
  const old: OAuth2Tokens = {
    accessToken: "old",
    tokenType: "Bearer",
    refreshToken: "rt",
    idToken: oldIdToken,
    idTokenClaims: await client.verifyIdToken(oldIdToken),
    raw: {},
  };

  idToken = jwt(claims({ sub: "user-2" }));
  await assert.rejects(client.refresh(old), /different user/);

  idToken = undefined;
  const kept = await client.refresh(old);

  assert.equal(kept.idToken, oldIdToken);
  assert.equal(kept.idTokenClaims?.sub, "user-1");
});
