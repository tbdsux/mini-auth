import assert from "node:assert/strict";
import { test } from "node:test";
import { memoryStore, rateLimit } from "./index.ts";

// A whole second, in seconds since the epoch.
const T = 1_700_000_000;

test("allows `limit` calls, then blocks until the window ends", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: T * 1000 });

  const limiter = rateLimit({ limit: 3, window: 60, store: memoryStore() });

  for (const remaining of [2, 1, 0]) {
    assert.deepEqual(await limiter.consume("a"), { allowed: true, remaining, resetAt: T + 60, retryAfter: 0 });
  }

  assert.deepEqual(await limiter.consume("a"), { allowed: false, remaining: 0, resetAt: T + 60, retryAfter: 60 });

  // Blocked calls count too, but do not push back the end of the window.
  t.mock.timers.tick(59_500);

  assert.deepEqual(await limiter.consume("a"), { allowed: false, remaining: 0, resetAt: T + 60, retryAfter: 1 });

  t.mock.timers.tick(500);

  assert.deepEqual(await limiter.consume("a"), { allowed: true, remaining: 2, resetAt: T + 120, retryAfter: 0 });
});

test("resetAt and retryAfter round up to a whole second, never early", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: T * 1000 + 500 });

  const limiter = rateLimit({ limit: 1, window: 60, store: memoryStore() });

  // The window ends at T + 60.5.
  assert.equal((await limiter.consume("a")).resetAt, T + 61);

  const { retryAfter } = await limiter.consume("a");

  assert.equal(retryAfter, 60);

  t.mock.timers.tick(retryAfter * 1000);

  assert.equal((await limiter.consume("a")).allowed, true);
});

test("keys are counted separately, and reset clears one", async () => {
  const limiter = rateLimit({ limit: 1, window: 60, store: memoryStore() });

  assert.equal((await limiter.consume("login:ada")).allowed, true);
  assert.equal((await limiter.consume("login:ada")).allowed, false);
  assert.equal((await limiter.consume("login:bob")).allowed, true);

  await limiter.reset("login:ada");

  assert.equal((await limiter.consume("login:ada")).allowed, true);
  assert.equal((await limiter.consume("login:bob")).allowed, false);
});

test("the memory store drops expired keys once it holds 1000", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: T * 1000 });

  const store = memoryStore();
  const deleted = t.mock.method(Map.prototype, "delete");
  const sweptOld = () => deleted.mock.calls.filter((call) => String(call.arguments[0]).startsWith("old:")).length;

  for (let i = 0; i < 999; i++) await store.increment(`old:${i}`, Date.now(), 60_000);

  await store.increment("live", Date.now(), 600_000);

  t.mock.timers.tick(61_000);

  assert.equal(sweptOld(), 0);
  // The map holds 1000 keys, so this increment sweeps the 999 expired ones first.
  assert.deepEqual(await store.increment("new", Date.now(), 60_000), { count: 1, lastRequest: T * 1000 + 61_000 });
  assert.equal(sweptOld(), 999);
  assert.deepEqual(await store.increment("live", Date.now(), 600_000), { count: 2, lastRequest: T * 1000 });
});

test("a window ends exactly `window` milliseconds after it started", () => {
  const store = memoryStore();

  assert.deepEqual(store.increment("a", 1000, 500), { count: 1, lastRequest: 1000 });
  assert.deepEqual(store.increment("a", 1499, 500), { count: 2, lastRequest: 1000 });
  assert.deepEqual(store.increment("a", 1500, 500), { count: 1, lastRequest: 1500 });
});

test("rejects a bad limit or window", () => {
  const store = memoryStore();

  for (const limit of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => rateLimit({ limit, window: 60, store }), /limit must be a positive integer/, String(limit));
  }

  for (const window of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => rateLimit({ limit: 5, window, store }), /window must be a positive number/, String(window));
  }
});
