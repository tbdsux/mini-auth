import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { buildLink, codeLookup, createCode, createToken, tokenIdentifier, verifyCode, verifyToken } from "./index.ts";

const sha256 = (value: string) => createHash("sha256").update(value).digest("base64url");

test("createToken returns a 32-byte base64url token and a verification row keyed by its SHA-256", async () => {
  const before = Date.now();
  const { token, verification } = await createToken({ ttl: 900, value: "a@b.co" });
  const { id, identifier, value, expiresAt, createdAt, updatedAt } = verification;

  assert.equal(Buffer.from(token, "base64url").length, 32);
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(identifier, `magic-link:${sha256(token)}`);
  assert.equal(await tokenIdentifier(token), identifier);
  assert.equal(value, "a@b.co");
  assert.ok(createdAt.getTime() >= before && createdAt.getTime() <= Date.now());
  assert.equal(updatedAt.getTime(), createdAt.getTime());
  assert.equal(expiresAt.getTime(), createdAt.getTime() + 900_000);
  assert.deepEqual(Object.keys(verification).toSorted(), [
    "createdAt",
    "expiresAt",
    "id",
    "identifier",
    "updatedAt",
    "value",
  ]);

  const other = await createToken({ ttl: 900, value: "a@b.co" });

  assert.notEqual(other.token, token);
  assert.notEqual(other.verification.id, id);
});

test("verifyToken round-trips and rejects a wrong token", async () => {
  const { token, verification } = await createToken({ ttl: 900, value: "a@b.co" });
  const other = (await createToken({ ttl: 900, value: "a@b.co" })).token;

  assert.equal(await verifyToken(token, verification), true);
  assert.equal(await verifyToken(other, verification), false);
  assert.equal(await verifyToken(verification.identifier, verification), false);
  assert.equal(await verifyToken("", verification), false);
  assert.equal(await verifyToken(token, { ...verification, identifier: "short" }), false);
});

test("verifyToken and verifyCode return false once expired", async () => {
  const { token, verification } = await createToken({ ttl: 60, value: "a@b.co" });
  const { expiresAt } = verification;
  const issued = await createCode({ ttl: 60, key: "a@b.co" });

  assert.equal(await verifyToken(token, verification, { now: new Date(expiresAt.getTime() - 1) }), true);
  assert.equal(await verifyToken(token, verification, { now: expiresAt }), false);
  // The code's own expiry: it is created after the token, so on a slow machine it expires later than the token does.
  assert.equal(await verifyCode(issued.code, issued.verification, { now: issued.verification.expiresAt }), false);
  assert.equal(await verifyToken(token, { ...verification, expiresAt: new Date(Number.NaN) }), false);
});

test("verifyToken and verifyCode take expiresAt as an ISO string or milliseconds, as a JSON store gives it back", async () => {
  const { token, verification } = await createToken({ ttl: 60, value: "a@b.co" });
  const issued = await createCode({ ttl: 60, key: "a@b.co" });
  const before = { now: new Date(verification.expiresAt.getTime() - 1) };
  const at = { now: verification.expiresAt };
  // A row through JSON.stringify and JSON.parse: its dates come back as ISO strings.
  const stored = JSON.parse(JSON.stringify(verification));

  assert.equal(typeof stored.expiresAt, "string");
  assert.equal(await verifyToken(token, stored, before), true);
  assert.equal(await verifyToken(token, stored, at), false);
  assert.equal(
    await verifyToken(token, { ...verification, expiresAt: verification.expiresAt.getTime() }, before),
    true,
  );
  assert.equal(await verifyToken(token, { ...verification, expiresAt: verification.expiresAt.getTime() }, at), false);
  assert.equal(await verifyCode(issued.code, JSON.parse(JSON.stringify(issued.verification))), true);
  assert.equal(await verifyToken(token, { ...verification, expiresAt: "not a date" }), false);
});

test("createCode round-trips and rejects a wrong code", async () => {
  const { code, verification } = await createCode({ ttl: 600, key: "a@b.co" });
  const wrong = String((Number(code) + 1) % 1e6).padStart(6, "0");

  assert.match(code, /^\d{6}$/);
  assert.equal(verification.identifier, "login-code:a@b.co");
  assert.equal(verification.value, sha256(code));
  assert.equal(verification.expiresAt.getTime(), verification.createdAt.getTime() + 600_000);
  assert.deepEqual(await codeLookup("a@b.co", code), {
    identifier: verification.identifier,
    value: verification.value,
  });
  assert.equal(await verifyCode(code, verification), true);
  assert.equal(await verifyCode(wrong, verification), false);
  assert.match((await createCode({ ttl: 600, key: "a@b.co", digits: 8 })).code, /^\d{8}$/);
});

test("createCode digits are roughly uniform", async () => {
  const counts = Array.from({ length: 10 }, () => 0);

  for (let i = 0; i < 2000; i++) {
    for (const digit of (await createCode({ ttl: 60, key: "k" })).code) counts[Number(digit)]!++;
  }

  // 12,000 digits, 1,200 expected each; a 15% band is far outside random noise (about 3%).
  for (const count of counts) assert.ok(count > 1020 && count < 1380, `digit counts ${counts}`);
});

test("rejects a bad ttl or digits", async () => {
  await assert.rejects(createToken({ ttl: 0, value: "a@b.co" }), /ttl/);
  await assert.rejects(createToken({ ttl: Number.NaN, value: "a@b.co" }), /ttl/);
  await assert.rejects(createCode({ ttl: Number.POSITIVE_INFINITY, key: "k" }), /ttl/);
  await assert.rejects(createCode({ ttl: 60, key: "k", digits: 3 }), /digits/);
  await assert.rejects(createCode({ ttl: 60, key: "k", digits: 6.5 }), /digits/);
});

test("buildLink adds the token and params to the query", () => {
  assert.equal(buildLink("https://app.example.com/login", "abc"), "https://app.example.com/login?token=abc");
  assert.equal(
    buildLink("https://app.example.com/login?ref=mail#x", "a+b/c", { email: "a@b.co", token: "spoof" }),
    "https://app.example.com/login?ref=mail&email=a%40b.co&token=a%2Bb%2Fc#x",
  );
  assert.throws(() => buildLink("/login", "abc"));
});
