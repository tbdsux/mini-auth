import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mock, test } from "node:test";
import { type CookieSource, createDatabaseSession, type SessionRow } from "./index.ts";

const sessions = createDatabaseSession({ maxAge: 60 });

/** The `Cookie` request header a browser would send back for a `Set-Cookie` value. */
const echo = (setCookie: string) => setCookie.split(";")[0]!;

/** A table of session rows, looked up by `token`. */
function table() {
  const rows = new Map<string, SessionRow>();
  const find = mock.fn((token: string) => rows.get(token));

  return { rows, find };
}

test("create returns a session row and a cookie carrying a token whose hash is the row's token", async (t) => {
  t.after(() => mock.timers.reset());
  mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });

  const { session, cookie } = await sessions.create("user-1", { ipAddress: "203.0.113.7", userAgent: "curl/8" });
  const token = echo(cookie).slice("session=".length);

  assert.match(cookie, /^session=[\w-]{43}; Path=\/; Max-Age=60; HttpOnly; Secure; SameSite=Lax$/);
  assert.equal(session.token, createHash("sha256").update(token).digest("base64url"));
  assert.notEqual(session.token, token);
  assert.match(session.id, /^[\da-f-]{36}$/);
  assert.deepEqual(
    { ...session, id: undefined, token: undefined },
    {
      id: undefined,
      token: undefined,
      userId: "user-1",
      expiresAt: new Date(1_700_000_060_000),
      ipAddress: "203.0.113.7",
      userAgent: "curl/8",
      createdAt: new Date(1_700_000_000_000),
      updatedAt: new Date(1_700_000_000_000),
    },
  );

  const other = await sessions.create("user-1");

  assert.notEqual(other.session.token, session.token);
  assert.equal(other.session.ipAddress, null);
  assert.equal(other.session.userAgent, null);
});

test("get finds the row by the cookie's hashed token, from any cookie source", async () => {
  const { rows, find } = table();
  const { session, cookie } = await sessions.create("user-1");

  rows.set(session.token, session);

  const header = `other=1; ${echo(cookie)}`;

  for (const source of [
    header,
    new Headers({ cookie: header }),
    new Request("https://example.com", { headers: { cookie: header } }),
    { headers: { cookie: header } }, // Node / Express / Fastify request
  ]) {
    assert.equal(await sessions.get(source, find), session);
  }

  assert.deepEqual(
    find.mock.calls.map((call) => call.arguments[0]),
    Array(4).fill(session.token),
  );
});

test("get returns null for an unknown or expired session, and skips find without a valid cookie", async (t) => {
  const { rows, find } = table();

  for (const source of [
    null,
    undefined,
    "",
    "other=1",
    new Request("https://example.com"),
    "session=short",
    `session=${"a".repeat(42)}!`,
    "session=v1.sealed.cookie",
  ] as CookieSource[]) {
    assert.equal(await sessions.get(source, find), null, JSON.stringify(source));
  }

  assert.equal(find.mock.callCount(), 0);

  const { session, cookie } = await sessions.create("user-1");

  assert.equal(await sessions.get(echo(cookie), find), null);

  rows.set(session.token, { ...session, expiresAt: new Date(Number.NaN) });

  assert.equal(await sessions.get(echo(cookie), find), null);

  t.after(() => mock.timers.reset());
  mock.timers.enable({ apis: ["Date"], now: Date.now() });

  const fresh = await sessions.create("user-1");

  rows.set(fresh.session.token, fresh.session);
  mock.timers.tick(59_999);

  assert.equal(await sessions.get(echo(fresh.cookie), find), fresh.session);

  mock.timers.tick(1);

  assert.equal(await sessions.get(echo(fresh.cookie), find), null);
});

test("destroy expires the cookie; options shape the cookie and are checked up front", async () => {
  assert.equal(sessions.destroy(), "session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");

  const named = createDatabaseSession({ maxAge: 60, cookieName: "sid", cookie: { sameSite: "Strict", path: "/app" } });

  assert.match(
    (await named.create("user-1")).cookie,
    /^sid=[\w-]{43}; Path=\/app; Max-Age=60; HttpOnly; Secure; SameSite=Strict$/,
  );

  for (const maxAge of [0, -1, 1.5, Number.NaN]) {
    assert.throws(() => createDatabaseSession({ maxAge }), /maxAge must be a positive integer/, String(maxAge));
  }

  assert.throws(() => createDatabaseSession({ maxAge: 60, cookieName: "bad name" }));
});

test("get takes expiresAt as an ISO string or milliseconds, as a JSON store gives it back", async (t) => {
  t.after(() => mock.timers.reset());
  mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });

  const kv = new Map<string, string>();
  const find = (token: string) => JSON.parse(kv.get(token) ?? "null");
  const { session, cookie } = await sessions.create("user-1");

  kv.set(session.token, JSON.stringify(session));

  const found = await sessions.get(echo(cookie), find);

  assert.equal(found?.userId, "user-1");
  assert.equal(found.expiresAt, "2023-11-14T22:14:20.000Z");

  kv.set(session.token, JSON.stringify({ ...session, expiresAt: session.expiresAt.getTime() }));

  assert.equal((await sessions.get(echo(cookie), find))?.userId, "user-1");

  kv.set(session.token, JSON.stringify({ ...session, expiresAt: "not a date" }));

  assert.equal(await sessions.get(echo(cookie), find), null);

  kv.set(session.token, JSON.stringify(session));
  mock.timers.tick(60_000);

  assert.equal(await sessions.get(echo(cookie), find), null);
});
