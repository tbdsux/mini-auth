import assert from "node:assert/strict";
import { pbkdf2Sync } from "node:crypto";
import { test } from "node:test";
import { hash, isPwned, needsRehash, verify } from "./index.ts";

// Low iterations keep the suite fast; the default is covered once.
const fast = { iterations: 1000 };

test("hash makes a self-describing string with a fresh salt, and verify accepts the password", async () => {
  const stored = await hash("correct horse");

  assert.match(stored, /^\$pbkdf2-sha512\$i=100000\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{86}$/);
  assert.ok(await verify("correct horse", stored));
  assert.notEqual(await hash("correct horse"), stored);

  const sha256 = await hash("correct horse", { ...fast, hash: "SHA-256" });

  assert.match(sha256, /^\$pbkdf2-sha256\$i=1000\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
  assert.ok(await verify("correct horse", sha256));
});

test("output matches PBKDF2 from node:crypto", async () => {
  const stored = await hash("pässword", { ...fast, hash: "SHA-256" });
  const [, , , salt = "", key = ""] = stored.split("$");
  const expected = pbkdf2Sync("pässword", Buffer.from(salt, "base64"), 1000, 32, "sha256");

  assert.equal(Buffer.from(key, "base64").toString("hex"), expected.toString("hex"));
});

test("verify rejects a wrong password", async () => {
  const stored = await hash("correct horse", fast);

  assert.equal(await verify("correct horsf", stored), false);
  assert.equal(await verify("", stored), false);
});

test("passwords are NFKC-normalized: composed and decomposed forms verify alike", async () => {
  const stored = await hash("café", fast);

  assert.ok(await verify("café", stored));
  assert.ok(await verify("ｃａｆé", stored)); // fullwidth "caf" folds under NFKC
});

test("verify returns false for malformed strings without throwing", async () => {
  const good = await hash("pw", fast);
  const [, alg, i, salt = "", key = ""] = good.split("$");
  const malformed = [
    "",
    "plaintext",
    good.slice(0, -1), // key one character short
    `$${alg}$${i}$${salt}$${key}$`,
    `$pbkdf2-md5$${i}$${salt}$${key}`,
    `$${alg}$i=0$${salt}$${key}`,
    `$${alg}$i=-5$${salt}$${key}`,
    `$${alg}$i=abc$${salt}$${key}`,
    `$${alg}$i=${"9".repeat(20)}$${salt}$${key}`,
    `$${alg}$i=${2 ** 32}$${salt}$${key}`, // above Web Crypto's unsigned long
    `$${alg}$${i}$AAAA$${key}`, // salt too short
    `$${alg}$${i}$${salt}$A`, // not base64
    `$${alg}$${i}$${salt}$${key.slice(0, 43)}`, // sha256-sized key under sha512
    `$argon2id$v=19$m=65536,t=3,p=4$${salt}$${key}`,
    null as unknown as string,
  ];

  for (const stored of malformed) assert.equal(await verify("pw", stored), false, String(stored));
});

test("hash rejects invalid options", async () => {
  await assert.rejects(hash("pw", { iterations: 0 }));
  await assert.rejects(hash("pw", { iterations: 1.5 }));
  await assert.rejects(hash("pw", { hash: "SHA-1" as "SHA-256" }));
  await assert.rejects(hash("pw", { hash: "toString" as "SHA-256" }), /unsupported hash/);
  await assert.rejects(hash("pw", { iterations: 2 ** 32 }), /invalid iterations/);
});

test("needsRehash flags other iterations, another hash, or a malformed string", async () => {
  const stored = await hash("pw", { iterations: 1000, hash: "SHA-256" });

  assert.equal(needsRehash(stored, { iterations: 1000, hash: "SHA-256" }), false);
  assert.equal(needsRehash(stored, { iterations: 2000, hash: "SHA-256" }), true);
  assert.equal(needsRehash(stored, { iterations: 1000, hash: "SHA-512" }), true);
  assert.equal(needsRehash(stored), true); // defaults: 100,000 and SHA-512
  assert.equal(needsRehash(await hash("pw")), false);
  assert.equal(needsRehash("garbage"), true);
});

// SHA-1("password") is 5BAA6 + this suffix.
const PASSWORD_SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

test("isPwned sends only a 5-character SHA-1 prefix and matches the suffix", async () => {
  const requests: [string, RequestInit][] = [];

  const fetch = async (url: string, init: RequestInit) => {
    requests.push([url, init]);

    return new Response(`0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n${PASSWORD_SUFFIX}:52256179\r\n`);
  };

  assert.equal(await isPwned("password", { fetch }), true);
  assert.deepEqual(requests[0], [
    "https://api.pwnedpasswords.com/range/5BAA6",
    { headers: { "add-padding": "true" }, redirect: "manual" },
  ]);
  assert.equal(await isPwned("correct horse battery staple", { fetch }), false);
});

test("isPwned ignores zero-count padding entries and throws on API errors", async () => {
  assert.equal(await isPwned("password", { fetch: async () => new Response(`${PASSWORD_SUFFIX}:0\r\n`) }), false);
  await assert.rejects(isPwned("password", { fetch: async () => new Response("", { status: 503 }) }), /503/);
  // A redirect is not followed: with `redirect: "manual"` it is a non-ok response.
  await assert.rejects(isPwned("password", { fetch: async () => new Response(null, { status: 302 }) }), /302/);
});
