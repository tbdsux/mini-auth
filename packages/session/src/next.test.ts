import assert from "node:assert/strict";
import { test } from "node:test";
import { nextSession } from "./next.ts";

// Mimics the Next.js `cookies()` store: `set` records the options, `get` returns `{ name, value }`.
function fakeCookies() {
  const jar = new Map<string, { value: string; options: unknown }>();

  return {
    jar,
    cookies: async () => ({
      get: (name: string) => (jar.has(name) ? { name, value: jar.get(name)!.value } : undefined),
      set: (name: string, value: string, options: unknown) => jar.set(name, { value, options }),
    }),
  };
}

const secrets = ["s".repeat(32)];

test("commit writes a sealed cookie with secure defaults that get reads back", async () => {
  const { jar, cookies } = fakeCookies();
  const session = nextSession<{ userId: number }>({ secrets, maxAge: 60, cookies });

  assert.equal(await session.get(), null);

  await session.commit({ userId: 1 });

  assert.match(jar.get("session")!.value, /^v1\./);

  assert.deepEqual(jar.get("session")!.options, {
    domain: undefined,
    path: "/",
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    maxAge: 60,
  });

  assert.deepEqual(await session.get(), { userId: 1 });

  await session.destroy();

  assert.deepEqual(jar.get("session"), {
    value: "",
    options: { domain: undefined, path: "/", httpOnly: true, secure: true, sameSite: "lax", maxAge: 0 },
  });

  assert.equal(await session.get(), null);
});

test("commit throws instead of setting a cookie browsers would drop", async () => {
  const { jar, cookies } = fakeCookies();

  await assert.rejects(nextSession({ secrets, maxAge: 60, cookies }).commit("x".repeat(3000)), /Cookie session is/);
  assert.equal(jar.size, 0);
});

test("get returns null for a tampered or foreign cookie", async () => {
  const { jar, cookies } = fakeCookies();
  const session = nextSession({ secrets, maxAge: 60, cookies });

  await session.commit("hi");

  jar.get("session")!.value = jar.get("session")!.value.slice(0, -2);

  assert.equal(await session.get(), null);

  await nextSession({ secrets: ["x".repeat(32)], maxAge: 60, cookies }).commit("hi");

  assert.equal(await session.get(), null);

  // Same secrets, another cookie name: its value copied into this cookie must not unseal.
  await nextSession({ secrets, maxAge: 60, cookieName: "pending", cookies }).commit("hi");
  jar.get("session")!.value = jar.get("pending")!.value;

  assert.equal(await session.get(), null);
});

test("cookieName and cookie options are passed through", async () => {
  const { jar, cookies } = fakeCookies();
  const session = nextSession({
    secrets,
    maxAge: 60,
    cookieName: "sid",
    cookie: { sameSite: "Strict", domain: "example.com", secure: false },
    cookies,
  });

  await session.commit("hi");

  assert.deepEqual(jar.get("sid")!.options, {
    domain: "example.com",
    path: "/",
    httpOnly: true,
    secure: false,
    sameSite: "strict",
    maxAge: 60,
  });

  assert.throws(() => nextSession({ secrets, maxAge: 60, cookieName: "a;b", cookies }), /name/);
});

test("bad config throws at creation", () => {
  const { cookies } = fakeCookies();

  assert.throws(() => nextSession({ secrets: ["short"], maxAge: 60, cookies }), /secrets/);
  assert.throws(() => nextSession({ secrets, maxAge: 1.5, cookies }), /maxAge/);
  assert.throws(
    () => nextSession({ secrets, maxAge: 60, cookies, cookie: { sameSite: "None", secure: false } }),
    /secure/,
  );
});
