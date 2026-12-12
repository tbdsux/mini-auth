import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { crc32 } from "node:zlib";
import { generateApiKey, hashApiKey, isApiKey } from "./index.ts";

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

test("generateApiKey returns a prefixed base62 key and a Better Auth apikey row", async () => {
  const before = Date.now();
  const { key, apikey } = await generateApiKey({ prefix: "sk_live" });

  assert.match(key, /^sk_live_[0-9A-Za-z]{49}$/);
  assert.equal(key.length, "sk_live_".length + 43 + 6);
  assert.deepEqual(Object.keys(apikey).toSorted(), ["createdAt", "id", "key", "prefix", "start", "updatedAt"]);
  assert.match(apikey.id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(apikey.key, createHash("sha256").update(key).digest("base64url"));
  assert.equal(apikey.prefix, "sk_live");
  assert.equal(apikey.start, key.slice(0, "sk_live_".length + 4));
  assert.ok(apikey.createdAt.getTime() >= before && apikey.createdAt.getTime() <= Date.now());
  assert.deepEqual(apikey.updatedAt, apikey.createdAt);
  assert.notEqual((await generateApiKey({ prefix: "sk_live" })).apikey.id, apikey.id);
});

test("keys are unique", async () => {
  const keys = new Set<string>();

  for (let i = 0; i < 1000; i++) keys.add((await generateApiKey({ prefix: "sk" })).key);

  assert.equal(keys.size, 1000);
});

test("secret characters are roughly uniform", async () => {
  const counts = new Map<string, number>();

  for (let i = 0; i < 2000; i++) {
    const { key } = await generateApiKey({ prefix: "sk" });

    for (const char of key.slice(3, -6)) counts.set(char, (counts.get(char) ?? 0) + 1);
  }

  // 86,000 characters, about 1,387 expected each; a 15% band is far outside random noise (about 3%),
  // while modulo bias would make 8 characters 25% more likely.
  assert.equal(counts.size, 62);

  for (const count of counts.values()) assert.ok(count > 1180 && count < 1595, `character counts ${[...counts]}`);
});

test("the checksum is CRC32 (IEEE) of prefix_secret, base62 in 6 characters", async () => {
  for (let i = 0; i < 100; i++) {
    const { key } = await generateApiKey({ prefix: "sk_live" });
    const decoded = Array.from(key.slice(-6)).reduce((value, char) => value * 62 + BASE62.indexOf(char), 0);

    assert.equal(decoded, crc32(key.slice(0, -6)));
  }

  // Computed with Python's zlib.crc32 ("123456789" gives 0xcbf43926 there, the standard check value).
  assert.equal(isApiKey(`sk_test_${"0".repeat(43)}1NyHUD`), true);
  assert.equal(isApiKey(`acme_sk_live_${BASE62.slice(0, 43)}2Dj4d4`), true);
});

test("hashApiKey is stable and plain SHA-256, unpadded base64url like Better Auth's default hasher", async () => {
  const { key, apikey } = await generateApiKey({ prefix: "sk_live" });

  assert.equal(await hashApiKey(key), apikey.key);
  assert.match(apikey.key, /^[\w-]{43}$/);
  // SHA-256("abc"), base64url without "=".
  assert.equal(await hashApiKey("abc"), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
  assert.equal(await hashApiKey(key), await hashApiKey(key));
});

test("isApiKey accepts generated keys, with or without the prefix", async () => {
  const { key } = await generateApiKey({ prefix: "sk_live" });

  assert.equal(isApiKey(key), true);
  assert.equal(isApiKey(key, { prefix: "sk_live" }), true);
  assert.equal(isApiKey(key, { prefix: "sk_test" }), false);
  assert.equal(isApiKey(key, { prefix: "sk" }), false);
  assert.equal(isApiKey(key, { prefix: "live" }), false);
});

test("isApiKey rejects any changed character", async () => {
  const { key } = await generateApiKey({ prefix: "sk_live" });

  // CRC32 catches every change within 32 bits, so every single-character change fails.
  for (let i = 0; i < key.length; i++) {
    const changed = key.slice(0, i) + (key[i] === "a" ? "b" : "a") + key.slice(i + 1);

    assert.equal(isApiKey(changed), false, changed);
  }
});

test("isApiKey rejects truncated, extended and wrapped keys", async () => {
  const { key } = await generateApiKey({ prefix: "sk_live" });

  for (const bad of [
    "",
    "sk_live",
    "sk_live_",
    key.slice(0, -1),
    key.slice(1),
    `${key}a`,
    `a${key}`,
    ` ${key}`,
    `${key}\n`,
    `Bearer ${key}`,
  ]) {
    assert.equal(isApiKey(bad), false, bad);
  }
});

test("prefixes may contain _", async () => {
  const { key, apikey } = await generateApiKey({ prefix: "acme_sk_live" });

  assert.match(key, /^acme_sk_live_[0-9A-Za-z]{49}$/);
  assert.equal(apikey.prefix, "acme_sk_live");
  assert.match(apikey.start, /^acme_sk_live_[0-9A-Za-z]{4}$/);
  assert.equal(isApiKey(key), true);
  assert.equal(isApiKey(key, { prefix: "acme_sk_live" }), true);
  assert.equal(isApiKey(key, { prefix: "sk_live" }), false);
  assert.equal(isApiKey(key, { prefix: "acme" }), false);
  assert.equal(isApiKey((await generateApiKey({ prefix: "a" })).key, { prefix: "a" }), true);
});

test("generateApiKey rejects an invalid prefix", async () => {
  for (const prefix of ["", "_sk", "sk_", "1sk", "sk-live", "sk live", "ské", "sk_live\n"]) {
    await assert.rejects(generateApiKey({ prefix }), /prefix/, prefix);
  }
});
