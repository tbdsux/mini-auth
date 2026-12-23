import assert from "node:assert/strict";
import { createHmac, pbkdf2Sync, scryptSync } from "node:crypto";
import { test } from "node:test";
import { hash, isPwned, needsRehash, scrypt, verify } from "./index.ts";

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

// Small scrypt settings keep the suite fast; the default is covered once.
const fastScrypt = { algorithm: "scrypt", cost: 16, blockSize: 2, parallelization: 2 } as const;

test("scrypt: hash makes a PHC string that verify accepts, and the key matches node:crypto", async () => {
  const stored = await hash("pässword", fastScrypt);

  assert.match(stored, /^\$scrypt\$ln=4,r=2,p=2\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
  assert.ok(await verify("pässword", stored));
  assert.equal(await verify("passwort", stored), false);

  const [, , , salt = "", key = ""] = stored.split("$");
  const expected = scryptSync("pässword", Buffer.from(salt, "base64"), 32, { N: 16, r: 2, p: 2 });

  assert.equal(Buffer.from(key, "base64").toString("hex"), expected.toString("hex"));
});

test("scrypt: the default is N=2^14, r=8, p=5 and matches node:crypto", async () => {
  const stored = await hash("correct horse", { algorithm: "scrypt" });
  const [, , params, salt = "", key = ""] = stored.split("$");
  const expected = scryptSync("correct horse", Buffer.from(salt, "base64"), 32, { N: 2 ** 14, r: 8, p: 5 });

  assert.equal(params, "ln=14,r=8,p=5");
  assert.equal(Buffer.from(key, "base64").toString("hex"), expected.toString("hex"));
  assert.ok(await verify("correct horse", stored));
});

test("scrypt: hash rejects invalid options, verify rejects oversized stored settings", async () => {
  const defaults = { algorithm: "scrypt" } as const;

  await assert.rejects(hash("pw", { ...defaults, cost: 1000 }), /invalid scrypt options/); // not a power of two
  await assert.rejects(hash("pw", { ...defaults, cost: 1 }));
  await assert.rejects(hash("pw", { ...defaults, cost: 2 ** 24 })); // 16 GiB
  await assert.rejects(hash("pw", { ...defaults, blockSize: 0 }));
  await assert.rejects(hash("pw", { ...defaults, parallelization: 1.5 }));
  await assert.rejects(hash("pw", { ...defaults, parallelization: 100 }));

  const [, , , salt = "", key = ""] = (await hash("pw", fastScrypt)).split("$");

  assert.equal(await verify("pw", `$scrypt$ln=30,r=8,p=1$${salt}$${key}`), false);
  assert.equal(await verify("pw", `$scrypt$ln=04,r=2,p=2$${salt}$${key}`), false);
  assert.equal(await verify("pw", `$scrypt$ln=4,r=2,p=2$${salt}$${key}AAAA`), false);
});

test("needsRehash tells PBKDF2 from scrypt and compares scrypt settings", async () => {
  const stored = await hash("pw", fastScrypt);

  assert.equal(needsRehash(stored, fastScrypt), false);
  assert.equal(needsRehash(stored, { ...fastScrypt, parallelization: 3 }), true);
  assert.equal(needsRehash(stored, { algorithm: "scrypt" }), true);
  assert.equal(needsRehash(stored), true); // default is PBKDF2
  assert.equal(needsRehash(await hash("pw", fast), fastScrypt), true);
});

test("scrypt returns the raw key for custom formats: any salt and key length, password not normalized", async () => {
  const salt = new TextEncoder().encode("a hex salt used as text");
  const options = { cost: 16, blockSize: 16, parallelization: 1, keyLength: 64 };
  const key = await scrypt("ｃａｆé", salt, options);

  assert.deepEqual(Buffer.from(key), scryptSync("ｃａｆé", salt, 64, { N: 16, r: 16, p: 1 }));
  assert.equal((await scrypt("pw", salt, { cost: 16 })).length, 32);
  await assert.rejects(scrypt("pw", salt, { cost: 1000 }), /invalid scrypt options/);
  await assert.rejects(scrypt("pw", salt, { keyLength: 0 }), /invalid scrypt options/);
});

test("scrypt pauses so timers run while it works", async () => {
  let ticks = 0;
  const timer = setInterval(() => ticks++, 1);

  await hash("correct horse", { algorithm: "scrypt" });
  clearInterval(timer);

  assert.ok(ticks >= 5, `only ${ticks} timer ticks ran during the hash`);
});

const pepper = { id: "1", secret: "server secret" };

test("pepper: the hash names its id, is HMAC-SHA256 of the password, and needs the secret to verify", async () => {
  const stored = await hash("pässword", { ...fast, hash: "SHA-256", pepper });

  assert.match(stored, /^\$pbkdf2-sha256\$i=1000,k=1\$/);
  assert.ok(await verify("pässword", stored, { pepper }));
  assert.equal(await verify("pässword", stored, { pepper: { id: "1", secret: "another secret" } }), false);
  await assert.rejects(verify("pässword", stored), /no pepper with id "1"/);

  const [, , , salt = "", key = ""] = stored.split("$");
  const peppered = createHmac("sha256", "server secret").update("pässword").digest();
  const expected = pbkdf2Sync(peppered, Buffer.from(salt, "base64"), 1000, 32, "sha256");

  assert.equal(Buffer.from(key, "base64").toString("hex"), expected.toString("hex"));

  const scrypted = await hash("pw", { ...fastScrypt, pepper });

  assert.match(scrypted, /^\$scrypt\$ln=4,r=2,p=2,k=1\$/);
  assert.ok(await verify("pw", scrypted, { pepper }));
});

test("pepper: rotation and adoption go through needsRehash", async () => {
  const next = { id: "2", secret: "new secret" };
  const old = await hash("pw", { ...fast, pepper });
  const plain = await hash("pw", fast);

  // Old and unpeppered hashes still verify once the new pepper is configured, and are flagged for a rehash.
  assert.ok(await verify("pw", old, { pepper: [next, pepper] }));
  assert.ok(await verify("pw", plain, { pepper: [next, pepper] }));
  assert.equal(needsRehash(old, { ...fast, pepper: next }), true);
  assert.equal(needsRehash(plain, { ...fast, pepper: next }), true);
  assert.equal(needsRehash(old, { ...fast, pepper }), false);
  assert.equal(needsRehash(old, fast), true);

  await assert.rejects(hash("pw", { pepper: { id: "bad id", secret: "s" } }), /invalid pepper/);
  await assert.rejects(hash("pw", { pepper: { id: "1", secret: "" } }), /invalid pepper/);
});

test("maxLength: hash throws and verify returns false for an over-long password", async () => {
  const long = "a".repeat(257);

  await assert.rejects(hash(long, fast), /longer than 256/);
  assert.ok(await hash("a".repeat(256), fast));

  const stored = await hash(long, { ...fast, maxLength: 300 });

  assert.equal(await verify(long, stored), false);
  assert.ok(await verify(long, stored, { maxLength: 300 }));

  // NaN would turn the limit off.
  for (const maxLength of [Number.NaN, 0, -1]) {
    await assert.rejects(hash("pw", { ...fast, maxLength }), /invalid maxLength/);
    await assert.rejects(verify("pw", stored, { maxLength }), /invalid maxLength/);
  }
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

  const down = new Response("try later", { status: 503 });

  await assert.rejects(isPwned("password", { fetch: async () => down }), /503/);
  assert.equal(down.bodyUsed, true, "the error's body is released");
  // A redirect is not followed: with `redirect: "manual"` it is a non-ok response.
  await assert.rejects(isPwned("password", { fetch: async () => new Response(null, { status: 302 }) }), /302/);
});
