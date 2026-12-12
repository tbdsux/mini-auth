import assert from "node:assert/strict";
import { test } from "node:test";
import { base64UrlDecode, base64UrlEncode, isObject, randomToken, sha256, timingSafeEqual } from "./index.ts";

test("base64url round-trips, including input too large to spread", () => {
  const bytes = new Uint8Array(300_000).map((_, i) => i);

  assert.deepEqual(base64UrlDecode(base64UrlEncode(bytes)), bytes);
  assert.equal(base64UrlEncode(new Uint8Array([0xfb, 0xff])), "-_8");
});

test("base64UrlDecode rejects other spellings", () => {
  for (const value of ["-_8=", "+/8", "-_ 8", "A", "QR"]) assert.throws(() => base64UrlDecode(value), TypeError, value);
});

test("sha256 hashes strings as UTF-8", async () => {
  assert.equal(base64UrlEncode(await sha256("abc")), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
  assert.deepEqual(await sha256(new TextEncoder().encode("abc")), await sha256("abc"));
});

test("randomToken is 32 random bytes", () => {
  assert.match(randomToken(), /^[\w-]{43}$/);
  assert.notEqual(randomToken(), randomToken());
});

test("timingSafeEqual compares strings and bytes", () => {
  assert.equal(timingSafeEqual("123456", "123456"), true);
  assert.equal(timingSafeEqual("123456", "123457"), false);
  assert.equal(timingSafeEqual("12345", "123456"), false);
  assert.equal(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
  assert.equal(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])), false);
});

test("isObject excludes null and arrays", () => {
  assert.equal(isObject({}), true);
  assert.equal(isObject(null), false);
  assert.equal(isObject([]), false);
  assert.equal(isObject("x"), false);
});
