import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { buildLink, createCode, createToken, verifyCode, verifyToken } from "./index.ts";

test("createToken returns a 32-byte base64url token and its SHA-256", async () => {
  const before = Date.now();
  const { token, tokenHash, expiresAt } = await createToken({ ttl: 900 });

  assert.equal(Buffer.from(token, "base64url").length, 32);
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(tokenHash, createHash("sha256").update(token).digest("base64url"));
  assert.ok(expiresAt.getTime() >= before + 900_000 && expiresAt.getTime() <= Date.now() + 900_000);
  assert.notEqual((await createToken({ ttl: 900 })).token, token);
});

test("verifyToken round-trips and rejects a wrong token", async () => {
  const { token, tokenHash, expiresAt } = await createToken({ ttl: 900 });

  assert.equal(await verifyToken(token, { tokenHash, expiresAt }), true);
  assert.equal(await verifyToken((await createToken({ ttl: 900 })).token, { tokenHash, expiresAt }), false);
  assert.equal(await verifyToken(tokenHash, { tokenHash, expiresAt }), false);
  assert.equal(await verifyToken("", { tokenHash, expiresAt }), false);
  assert.equal(await verifyToken(token, { tokenHash: "short", expiresAt }), false);
});

test("verifyToken and verifyCode return false once expired", async () => {
  const { token, tokenHash, expiresAt } = await createToken({ ttl: 60 });
  const { code, codeHash } = await createCode({ ttl: 60 });

  assert.equal(await verifyToken(token, { tokenHash, expiresAt, now: new Date(expiresAt.getTime() - 1) }), true);
  assert.equal(await verifyToken(token, { tokenHash, expiresAt, now: expiresAt }), false);
  assert.equal(await verifyCode(code, { codeHash, expiresAt, now: new Date(expiresAt.getTime() + 1) }), false);
  assert.equal(await verifyToken(token, { tokenHash, expiresAt: new Date(Number.NaN) }), false);
});

test("createCode round-trips and rejects a wrong code", async () => {
  const { code, codeHash, expiresAt } = await createCode({ ttl: 600 });
  const wrong = String((Number(code) + 1) % 1e6).padStart(6, "0");

  assert.match(code, /^\d{6}$/);
  assert.equal(await verifyCode(code, { codeHash, expiresAt }), true);
  assert.equal(await verifyCode(wrong, { codeHash, expiresAt }), false);
  assert.match((await createCode({ ttl: 600, digits: 8 })).code, /^\d{8}$/);
});

test("createCode digits are roughly uniform", async () => {
  const counts = Array.from({ length: 10 }, () => 0);

  for (let i = 0; i < 2000; i++) {
    for (const digit of (await createCode({ ttl: 60 })).code) counts[Number(digit)]!++;
  }

  // 12,000 digits, 1,200 expected each; a 15% band is far outside random noise (about 3%).
  for (const count of counts) assert.ok(count > 1020 && count < 1380, `digit counts ${counts}`);
});

test("rejects a bad ttl or digits", async () => {
  await assert.rejects(createToken({ ttl: 0 }), /ttl/);
  await assert.rejects(createToken({ ttl: Number.NaN }), /ttl/);
  await assert.rejects(createCode({ ttl: 60, digits: 3 }), /digits/);
  await assert.rejects(createCode({ ttl: 60, digits: 6.5 }), /digits/);
});

test("buildLink adds the token and params to the query", () => {
  assert.equal(buildLink("https://app.example.com/login", "abc"), "https://app.example.com/login?token=abc");
  assert.equal(
    buildLink("https://app.example.com/login?ref=mail#x", "a+b/c", { email: "a@b.co", token: "spoof" }),
    "https://app.example.com/login?ref=mail&email=a%40b.co&token=a%2Bb%2Fc#x",
  );
  assert.throws(() => buildLink("/login", "abc"));
});
