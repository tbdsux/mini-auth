import assert from "node:assert/strict";
import { test } from "node:test";
import { parseCookies, seal, serializeCookie, unseal } from "./index.ts";

test("serializeCookie has secure defaults", () => {
  assert.equal(serializeCookie("sid", "abc"), "sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax");
});

test("serializeCookie applies options and encodes the value", () => {
  const cookie = serializeCookie("sid", "a b;c", {
    maxAge: 3600,
    domain: "example.com",
    path: "/app",
    httpOnly: false,
    secure: false,
    sameSite: "Strict",
  });

  assert.equal(cookie, "sid=a%20b%3Bc; Path=/app; Max-Age=3600; Domain=example.com; SameSite=Strict");

  assert.equal(serializeCookie("sid", "", { maxAge: 0 }), "sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
});

test("serializeCookie rejects header injection", () => {
  assert.throws(() => serializeCookie("a b", "x"), /name/);
  assert.throws(() => serializeCookie("a;b", "x"), /name/);
  assert.throws(() => serializeCookie("sid", "x", { path: "/; Domain=evil.com" }), /attribute/);
  assert.throws(() => serializeCookie("sid", "x", { domain: "a\r\nSet-Cookie: x" }), /attribute/);
  assert.throws(() => serializeCookie("sid", "x", { maxAge: 1.5 }), /maxAge/);
  assert.throws(() => serializeCookie("sid", "x", { sameSite: "Lax; Domain=evil.com" as "Lax" }), /SameSite/);
  assert.throws(() => serializeCookie("sid", "x", { sameSite: "None", secure: false }), /secure/);
});

test("serializeCookie throws for a prefixed name without the attributes browsers require", () => {
  assert.equal(serializeCookie("__Host-sid", "x"), "__Host-sid=x; Path=/; HttpOnly; Secure; SameSite=Lax");
  assert.ok(serializeCookie("__Secure-sid", "x", { domain: "example.com", path: "/app" }));

  assert.throws(() => serializeCookie("__Secure-sid", "x", { secure: false }), /secure/);
  assert.throws(() => serializeCookie("__Host-sid", "x", { secure: false }), /secure/);
  assert.throws(() => serializeCookie("__Host-sid", "x", { domain: "example.com" }), /no domain/);
  assert.throws(() => serializeCookie("__Host-sid", "x", { path: "/app" }), /path/);
  assert.throws(() => serializeCookie("__host-sid", "x", { path: "/app" }), /path/);
});

test("serializeCookie throws over 4096 bytes, attributes and encoding included", () => {
  const room = 4096 - serializeCookie("sid", "").length;

  assert.equal(serializeCookie("sid", "x".repeat(room)).length, 4096);
  assert.throws(() => serializeCookie("sid", "x".repeat(room + 1)), /4097 bytes/);
  assert.throws(() => serializeCookie("sid", "é".repeat(room / 2)), /bytes/);
});

test("parseCookies reads a Cookie header", () => {
  const cookies = parseCookies(" a=1; b = two%20words ; a=shadowed; bad%=%E0; flag; =x; __proto__=p");

  assert.deepEqual(Object.entries(cookies), [
    ["a", "1"],
    ["b", "two words"],
    ["bad%", "%E0"],
    ["__proto__", "p"],
  ]);

  assert.equal(Object.getPrototypeOf(cookies), null);

  assert.deepEqual(Object.keys(parseCookies(null)), []);
});

test("a sealed session survives a cookie round trip", async () => {
  const secrets = ["s".repeat(32)];
  const token = await seal({ userId: 1 }, { secrets, maxAge: 60 });
  const setCookie = serializeCookie("session", token, { maxAge: 60 });
  const header = setCookie.split(";")[0]!;

  assert.deepEqual(await unseal(parseCookies(header).session, { secrets }), { userId: 1 });
});
