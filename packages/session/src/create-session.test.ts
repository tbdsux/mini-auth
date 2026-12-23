import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mock, test } from "node:test";
import { Hono } from "hono";
import { type CookieSource, createSession, seal } from "./index.ts";

const secrets = ["s".repeat(32)];
const session = createSession<{ userId: number }>({ secrets, maxAge: 60 });

/** The `Cookie` request header a browser would send back for a `Set-Cookie` value. */
const echo = (setCookie: string) => setCookie.split(";")[0]!;

test("commit sets a cookie with secure defaults that get reads back", async () => {
  const setCookie = await session.commit({ userId: 1 });

  assert.match(setCookie, /^session=v1\.[\w.-]+; Path=\/; Max-Age=60; HttpOnly; Secure; SameSite=Lax$/);

  const cookie = `other=1; ${echo(setCookie)}`;

  for (const source of [
    cookie,
    new Headers({ cookie }),
    new Request("https://example.com", { headers: { cookie } }),
    { headers: { cookie } }, // Node / Express / Fastify request
  ]) {
    assert.deepEqual(await session.get(source), { userId: 1 });
  }
});

test("get returns null for a missing, tampered, foreign or expired cookie", async (t) => {
  const token = echo(await session.commit({ userId: 1 })).slice("session=".length);
  const foreign = await seal({ userId: 1 }, { secrets: ["x".repeat(32)], maxAge: 60, purpose: "session" });

  for (const source of [
    null,
    undefined,
    "",
    "other=1",
    new Headers(),
    new Request("https://example.com"),
    { headers: {} },
    { headers: { get: "spoofed" } }, // a client-sent "get" header on a Node request
    `session=${token.slice(0, -2)}`,
    `session=${foreign}`,
    "session=v1.garbage",
  ] as CookieSource[]) {
    assert.equal(await session.get(source), null, JSON.stringify(source));
  }

  t.after(() => mock.timers.reset());
  mock.timers.enable({ apis: ["Date"], now: Date.now() });

  const cookie = echo(await session.commit({ userId: 1 }));

  mock.timers.tick(60_000);

  assert.equal(await session.get(cookie), null);
});

test("get rejects another session's cookie sealed with the same secrets", async () => {
  const pending = createSession<{ userId: number }>({ secrets, maxAge: 60, cookieName: "pending" });
  const token = echo(await pending.commit({ userId: 1 })).slice("pending=".length);

  assert.deepEqual(await pending.get(`pending=${token}`), { userId: 1 });

  assert.equal(await session.get(`session=${token}`), null);
});

test("get rejects a token sealed with the same secrets for no purpose", async () => {
  const token = await seal({ userId: 1 }, { secrets, maxAge: 60 });

  assert.equal(await session.get(`session=${token}`), null);
});

test("commit throws instead of setting a cookie browsers would drop", async () => {
  const large = createSession<string>({ secrets, maxAge: 60 });

  assert.equal((await large.get(echo(await large.commit("x".repeat(2900)))))?.length, 2900);

  await assert.rejects(large.commit("x".repeat(3000)), /Cookie session is \d+ bytes/);
});

test("destroy expires the cookie with the same attributes", () => {
  assert.equal(session.destroy(), "session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
});

test("cookieName and cookie options apply to commit, get and destroy", async () => {
  const custom = createSession({
    secrets,
    maxAge: 60,
    cookieName: "__Host-sid",
    cookie: { sameSite: "Strict", path: "/app" },
  });
  const setCookie = await custom.commit("hi");

  assert.match(setCookie, /^__Host-sid=\S+; Path=\/app; Max-Age=60; HttpOnly; Secure; SameSite=Strict$/);

  assert.equal(await custom.get(echo(setCookie)), "hi");

  assert.equal(custom.destroy(), "__Host-sid=; Path=/app; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
});

test("bad config throws at creation", () => {
  assert.throws(() => createSession({ secrets, maxAge: 60, cookieName: "a b" }), /name/);
  assert.throws(() => createSession({ secrets, maxAge: 60, cookie: { path: "/;x" } }), /attribute/);
  assert.throws(() => createSession({ secrets, maxAge: 1.5 }), /maxAge/);
  assert.throws(() => createSession({ secrets: ["short"], maxAge: 60 }), /secrets/);
});

test("works in a Hono app", async () => {
  const app = new Hono()
    .post("/login", async (c) => {
      c.header("Set-Cookie", await session.commit({ userId: 7 }), { append: true });

      return c.body(null, 204);
    })
    .get("/me", async (c) => c.json(await session.get(c.req.raw)))
    .post("/logout", (c) => c.body(null, 204, { "Set-Cookie": session.destroy() }));

  const login = await app.request("/login", { method: "POST" });
  const cookie = echo(login.headers.get("set-cookie")!);

  assert.deepEqual(await (await app.request("/me", { headers: { cookie } })).json(), { userId: 7 });

  assert.equal(await (await app.request("/me")).json(), null);

  assert.match((await app.request("/logout", { method: "POST" })).headers.get("set-cookie")!, /Max-Age=0/);
});

test("works with a Node http server (and so Express and Fastify)", async (t) => {
  const server = createServer(async (req, res) => {
    if (req.url === "/login") res.appendHeader("Set-Cookie", await session.commit({ userId: 9 }));
    else res.write(JSON.stringify(await session.get(req)));

    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());

  const { port } = server.address() as { port: number };
  const login = await fetch(`http://127.0.0.1:${port}/login`);
  const me = await fetch(`http://127.0.0.1:${port}/me`, {
    headers: { cookie: echo(login.headers.get("set-cookie")!) },
  });

  assert.deepEqual(await me.json(), { userId: 9 });
});
