import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { type Alg, createRemoteJwks, decodeUnverified, type Jwk, JwtError, sign, verify } from "./index.ts";

const generate: Record<Alg, AlgorithmIdentifier | RsaHashedKeyGenParams | EcKeyGenParams | HmacKeyGenParams> = {
  HS256: { name: "HMAC", hash: "SHA-256" },
  HS384: { name: "HMAC", hash: "SHA-384" },
  HS512: { name: "HMAC", hash: "SHA-512" },
  RS256: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
  RS384: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
  RS512: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
  PS256: { name: "RSA-PSS", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
  PS384: { name: "RSA-PSS", hash: "SHA-384", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
  PS512: { name: "RSA-PSS", hash: "SHA-512", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
  ES256: { name: "ECDSA", namedCurve: "P-256" },
  ES384: { name: "ECDSA", namedCurve: "P-384" },
  ES512: { name: "ECDSA", namedCurve: "P-521" },
  EdDSA: { name: "Ed25519" },
  Ed25519: { name: "Ed25519" },
};

/** A private and public JWK for `alg` (the same secret for HMAC). */
async function keyPair(alg: Alg): Promise<{ privateKey: Jwk; publicKey: Jwk }> {
  const key = await crypto.subtle.generateKey(generate[alg], true, ["sign", "verify"]);

  if (key instanceof CryptoKey) {
    const secret = await crypto.subtle.exportKey("jwk", key);

    return { privateKey: secret, publicKey: secret };
  }

  return {
    privateKey: await crypto.subtle.exportKey("jwk", key.privateKey),
    publicKey: await crypto.subtle.exportKey("jwk", key.publicKey),
  };
}

const now = () => Math.floor(Date.now() / 1000);
const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");

test("sign then verify round-trips for every algorithm, with JWKs, CryptoKeys and a JWKS", async () => {
  for (const alg of Object.keys(generate) as Alg[]) {
    const { privateKey, publicKey } = await keyPair(alg);
    const token = await sign({ sub: "user-1" }, privateKey, { alg, kid: "k1", expiresIn: 60 });
    const claims = await verify(token, { key: publicKey, algorithms: [alg] });

    assert.equal(claims.sub, "user-1", alg);
    assert.ok(claims.exp && claims.exp > now(), alg);
    assert.deepEqual(decodeUnverified(token).header, { alg, typ: "JWT", kid: "k1" });

    const viaJwks = await verify(token, { jwks: [{ ...publicKey, kid: "k1" }], algorithms: [alg] });

    assert.equal(viaJwks.sub, "user-1", alg);
  }

  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const token = await sign({ sub: "u" }, pair.privateKey, { alg: "EdDSA" });

  assert.equal((await verify(token, { key: pair.publicKey, algorithms: ["EdDSA"] })).sub, "u");
});

test("a private JWK verifies with its public half", async () => {
  for (const alg of ["RS256", "ES256", "EdDSA"] as const) {
    const { privateKey } = await keyPair(alg);
    const token = await sign({ sub: "u" }, privateKey, { alg });

    assert.equal((await verify(token, { key: privateKey, algorithms: [alg] })).sub, "u", alg);
    await assert.rejects(
      verify(token, { key: (await keyPair(alg)).privateKey, algorithms: [alg] }),
      /signature is invalid/,
    );
  }
});

test("HS256 accepts a string secret", async () => {
  const token = await sign({ sub: "u" }, "secret", { alg: "HS256" });

  assert.equal((await verify(token, { key: "secret", algorithms: ["HS256"] })).sub, "u");
  await assert.rejects(verify(token, { key: "other", algorithms: ["HS256"] }), /signature is invalid/);
});

test("rejects tokens that fail any check", async () => {
  const rsa = await keyPair("RS256");
  const ec = await keyPair("ES256");
  const valid = await sign({ sub: "u" }, rsa.privateKey, { alg: "RS256" });
  const [header, , signature] = valid.split(".");
  const opts = { key: rsa.publicKey, algorithms: ["RS256"] as Alg[] };
  const token = (claims: Record<string, unknown>) => sign(claims, rsa.privateKey, { alg: "RS256" });
  const cases: [string, string, object?][] = [
    ["alg none", `${encode({ alg: "none" })}.${encode({ sub: "u" })}.`],
    ["alg none, with a signature", `${encode({ alg: "none" })}.${encode({ sub: "u" })}.${signature}`],
    ["alg not allowed", valid, { algorithms: ["ES256"] }],
    [
      "HMAC with an RSA public key",
      await sign({ sub: "u" }, JSON.stringify(rsa.publicKey), { alg: "HS256" }),
      {
        algorithms: ["RS256", "HS256"],
      },
    ],
    ["tampered payload", `${header}.${encode({ sub: "admin" })}.${signature}`],
    ["wrong key", valid, { key: ec.publicKey, algorithms: ["RS256", "ES256"] }],
    ["crit header", `${encode({ alg: "RS256", crit: ["x"] })}.${encode({})}.${signature}`],
    ["expired", await token({ exp: now() - 1 })],
    ["expired beyond tolerance", await token({ exp: now() - 30 }), { clockTolerance: 10 }],
    ["not yet valid", await token({ nbf: now() + 30 })],
    ["issued in the future", await token({ iat: now() + 30 })],
    ["exp not a number", await token({ exp: "never" })],
    ["exp checked against now", await token({ exp: now() + 60 }), { now: new Date(Date.now() + 120_000) }],
    ["wrong issuer", await token({ iss: "https://evil.test" }), { issuer: ["https://a.test", "https://b.test"] }],
    ["missing issuer", valid, { issuer: "https://a.test" }],
    ["wrong audience", await token({ aud: ["x", "y"] }), { audience: "app" }],
    ["missing audience", valid, { audience: "app" }],
    ["garbage", "not.a.jwt"],
    ["two segments", "a.b"],
    ["padded signature", `${valid}=`],
  ];

  for (const [name, jwt, extra] of cases) {
    await assert.rejects(verify(jwt, { ...opts, ...extra }), JwtError, name);
  }

  await assert.rejects(verify(valid, { algorithms: ["RS256"] }), TypeError, "no key");
  await assert.rejects(verify(valid, { ...opts, clockTolerance: Number.NaN }), TypeError, "NaN tolerance");

  const ok = await token({ iss: "https://b.test", aud: ["x", "app"], exp: now() - 5, nbf: now() + 5, iat: now() + 5 });

  assert.equal(
    (await verify(ok, { ...opts, issuer: ["https://a.test", "https://b.test"], audience: "app", clockTolerance: 10 }))
      .iss,
    "https://b.test",
  );
});

test("a JWKS only offers keys matching kid, alg and use", async () => {
  const { privateKey, publicKey } = await keyPair("RS256");
  const token = await sign({}, privateKey, { alg: "RS256", kid: "a" });
  const verifyWith = (jwks: Jwk[]) => verify(token, { jwks, algorithms: ["RS256"] });

  await verifyWith([{ ...publicKey, kid: "a", alg: "RS256", use: "sig" }]);
  await assert.rejects(verifyWith([{ ...publicKey, kid: "b" }]), /key is unknown/);
  await assert.rejects(verifyWith([{ ...publicKey, kid: "a", alg: "PS256" }]), /key is unknown/);
  await assert.rejects(verifyWith([{ ...publicKey, kid: "a", use: "enc" }]), /key is unknown/);
});

let keys: Jwk[] = [];
let requests = 0;
let redirect = false;

const server = createServer((req, res) => {
  requests++;

  if (redirect) return res.writeHead(302, { location: "/elsewhere" }).end();

  res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ keys }));
});
let url = "";

before(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks`;
});
after(() => server.close());

test("createRemoteJwks caches keys and refetches on an unknown kid at most once a minute", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });

  const first = await keyPair("ES256");
  const second = await keyPair("ES256");
  const jwks = createRemoteJwks(url);
  const options = { jwks, algorithms: ["ES256"] as Alg[] };

  keys = [{ ...first.publicKey, kid: "1" }];
  requests = 0;
  await verify(await sign({}, first.privateKey, { alg: "ES256", kid: "1" }), options);
  await verify(await sign({}, first.privateKey, { alg: "ES256", kid: "1" }), options);
  assert.equal(requests, 1, "cached");

  keys = [...keys, { ...second.publicKey, kid: "2" }];
  const rotated = await sign({ sub: "2" }, second.privateKey, { alg: "ES256", kid: "2" });

  await assert.rejects(verify(rotated, options), /key is unknown/, "no refetch right after a fetch");
  assert.equal(requests, 1);

  t.mock.timers.tick(61_000);
  assert.equal((await verify(rotated, options)).sub, "2");
  assert.equal(requests, 2);
});

test("createRemoteJwks keeps the cached keys while a refresh is in flight and after it fails", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });

  const key = await keyPair("ES256");
  const token = await sign({ sub: "1" }, key.privateKey, { alg: "ES256", kid: "1" });
  let release: (() => void) | undefined;
  let calls = 0;

  const jwks = createRemoteJwks("https://keys.test/jwks", {
    fetch: async () => {
      if (calls++ === 0) return Response.json({ keys: [{ ...key.publicKey, kid: "1" }] });

      // An outage: the refresh hangs, then fails.
      await new Promise<void>((resolve) => (release = resolve));

      return new Response("down", { status: 503 });
    },
  });
  const options = { jwks, algorithms: ["ES256"] as Alg[] };

  await verify(token, options);
  t.mock.timers.tick(61_000);

  const unknown = verify(await sign({}, key.privateKey, { alg: "ES256", kid: "2" }), options);

  // While the refresh hangs, a token the cached keys verify still passes.
  assert.equal((await verify(token, options)).sub, "1");
  release?.();
  await assert.rejects(unknown, /No JWKS/);
  assert.equal((await verify(token, options)).sub, "1", "a failed refresh keeps the keys");
});

test("createRemoteJwks stops trusting a removed key within 10 minutes, but keeps its keys through an outage", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });

  const revoked = await keyPair("ES256");
  const current = await keyPair("ES256");
  const old = await sign({}, revoked.privateKey, { alg: "ES256", kid: "1" });
  const token = await sign({}, current.privateKey, { alg: "ES256", kid: "2" });
  let served: Jwk[] | undefined = [
    { ...revoked.publicKey, kid: "1" },
    { ...current.publicKey, kid: "2" },
  ];
  let calls = 0;

  const jwks = createRemoteJwks("https://keys.test/jwks", {
    fetch: async () => {
      calls++;

      return served ? Response.json({ keys: served }) : new Response("down", { status: 503 });
    },
  });
  const options = { jwks, algorithms: ["ES256"] as Alg[] };

  await verify(old, options);
  served = undefined;
  t.mock.timers.tick(600_001);
  await verify(token, options);
  await verify(token, options);
  assert.equal(calls, 2, "a failed refetch keeps the keys and is not repeated right away");

  served = [{ ...current.publicKey, kid: "2" }];
  t.mock.timers.tick(60_001);

  // Together: neither may slip through on the old keys while they are being refetched.
  const results = await Promise.allSettled([verify(old, options), verify(old, options), verify(token, options)]);

  assert.deepEqual(
    results.map((result) => result.status),
    ["rejected", "rejected", "fulfilled"],
  );
  assert.equal(calls, 3, "concurrent verifications share one refetch");
});

test("createRemoteJwks refuses redirects, plain http and missing key sets", async () => {
  const seen: (RequestInit | undefined)[] = [];

  keys = [];
  redirect = true;
  await assert.rejects(
    createRemoteJwks(url, {
      fetch: (input, init) => {
        seen.push(init);

        return fetch(input, init);
      },
    })(false),
    /redirected/,
  );
  assert.equal(seen[0]?.redirect, "manual");
  assert.ok(seen[0]?.signal instanceof AbortSignal, "has a timeout");
  redirect = false;

  assert.throws(() => createRemoteJwks("http://keys.example.com/jwks"), /must use https/);
  assert.throws(() => createRemoteJwks("ftp://localhost/jwks"), /must use https/);
  await assert.rejects(createRemoteJwks(url, { fetch: async () => new Response("{}") })(false), /No JWKS/);
});
