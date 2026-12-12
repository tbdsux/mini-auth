# @tbdhdev/auth-rate-limit

Zero-dependency rate limiting for Node 24+ and edge runtimes: count calls per key, such as sign-in attempts per account, and block once a limit is reached. Storage is pluggable; a memory store is included for a single process.

Opinions: a fixed window, counted from a key's first call. Every call counts, blocked ones included, and blocking never pushes back the end of the window, so a client that keeps retrying is let back in on time. No sliding window, no headers helper: answer `429` with `Retry-After` yourself.

## Install

```sh
npm install @tbdhdev/auth-rate-limit
```

## Usage

Throttle sign-in by account. Count the attempt **before** checking the password, so a blocked attacker learns nothing even from the right one, and reset the count once the user is in:

```ts
import { memoryStore, rateLimit } from "@tbdhdev/auth-rate-limit";

// 5 attempts per 15 minutes. window is in seconds.
const limiter = rateLimit({ limit: 5, window: 15 * 60, store: memoryStore() });

const key = `login:${email.trim().toLowerCase()}`;
const result = await limiter.consume(key);

if (!result.allowed) {
  return new Response("Too many attempts", { status: 429, headers: { "retry-after": String(result.retryAfter) } });
}

if (!(await checkPassword(email, password))) return new Response("Wrong email or password", { status: 401 });

await limiter.reset(key);
```

Keying by account stops guessing one user's password from many IPs, but lets anyone lock that user out for a window. To also slow one IP trying many accounts, add a second, looser limiter keyed by IP (e.g. `ip:${address}`, 50 per 15 minutes) and require both to allow the attempt. Use the same store for both; the key prefixes keep them apart.

## API

- `rateLimit({ limit, window, store })` → `{ consume, reset }`. `limit` is a positive integer, `window` a positive number of seconds; anything else throws.
- `consume(key)` → `Promise<{ allowed, remaining, resetAt, retryAfter }>`. Counts one call. The `limit`-th call is allowed, the next is blocked. `remaining` is the calls left in the window, `resetAt` when it ends (seconds since the epoch), and `retryAfter` the seconds until then when blocked (0 when allowed).
- `reset(key)` → `Promise<void>`: forgets `key`'s count.
- `memoryStore()` → a `RateLimitStore` in a `Map`.

`resetAt` and `retryAfter` are rounded up to whole seconds, so they never come early.

## Storage

`memoryStore()` keeps counts in this process's memory: they are lost on restart, and each instance counts on its own. It drops expired keys whenever it has doubled in size (from 1000 keys), so keys from past windows don't pile up. Keys still inside their window are all kept, at roughly 600 bytes each: a flood of distinct keys, such as random emails at a sign-in form, grows it until their windows end (a million keys is about 600 MB). Where that matters, key by something the attacker can't vary freely, such as the IP, or use a store that caps its own size.

With more than one instance, implement `RateLimitStore` on shared storage. A key's record is a row of Better Auth's `rateLimit` table: its `count`, and in `lastRequest` the time its window started. Unlike Better Auth's own limiter, this library never moves `lastRequest` on later calls, so windows stay fixed. Times are milliseconds since the epoch:

```ts
interface RateLimitStore {
  /** Adds 1 to `key`'s count in one atomic step. A missing key, or one whose window started `window` or more ago, starts again at 1 with `lastRequest` set to `now`. */
  increment(key: string, now: number, window: number): Awaitable<{ count: number; lastRequest: number }>;
  delete(key: string): Awaitable<void>;
}
```

`increment` must be atomic. Reading the count and writing it back in two steps lets concurrent attempts all read the same count and all pass.

**SQL** (PostgreSQL, or SQLite 3.35+), on the `rate_limit` table: one upsert that starts an expired row again at 1. `$1` is a new row id, `$3` the current time and `$4` the window, both from the app's clock:

```sql
CREATE TABLE rate_limit (id TEXT PRIMARY KEY, key TEXT NOT NULL UNIQUE, count INTEGER NOT NULL, last_request BIGINT NOT NULL);

INSERT INTO rate_limit (id, key, count, last_request) VALUES ($1, $2, 1, $3)
ON CONFLICT (key) DO UPDATE SET
  count = CASE WHEN rate_limit.last_request <= $3 - $4 THEN 1 ELSE rate_limit.count + 1 END,
  last_request = CASE WHEN rate_limit.last_request <= $3 - $4 THEN excluded.last_request ELSE rate_limit.last_request END
RETURNING count, last_request;
```

```ts
const store: RateLimitStore = {
  async increment(key, now, window) {
    const { rows } = await db.query(UPSERT, [crypto.randomUUID(), key, now, window]); // UPSERT: the statement above

    // node-postgres returns BIGINT as a string.
    return { count: rows[0].count, lastRequest: Number(rows[0].last_request) };
  },
  delete: async (key) => void (await db.query("DELETE FROM rate_limit WHERE key = $1", [key])),
};
```

Better Auth's CLI names this table `rate_limit` for Drizzle and `rateLimit` (with a `lastRequest` column) for its own migrations; the columns are the same. Delete rows whose window has ended now and then (`DELETE FROM rate_limit WHERE last_request <= $1`, with now minus your longest window), so the table doesn't keep every key ever seen.

**Redis**: `INCR`, then `PEXPIREAT ... NX` to set the expiry only when the key has none (a new key), in one `MULTI` (Redis 7+; with ioredis). The window started `window` before the key expires:

```ts
const store: RateLimitStore = {
  async increment(key, now, window) {
    const [[, count], , [, expiry]] = (await redis
      .multi()
      .incr(key)
      .pexpireat(key, now + window, "NX")
      .pexpiretime(key)
      .exec()) as [unknown, number][];

    return { count, lastRequest: expiry - window };
  },
  delete: async (key) => void (await redis.del(key)),
};
```

Redis deletes the key when it expires, so the next `INCR` starts again at 1. Before Redis 7 (no `NX` or `PEXPIRETIME`), a Lua script does the same atomically and returns the key's TTL:

```lua
-- KEYS[1] = key, ARGV[1] = when a new window ends (now + window)
local count = redis.call("INCR", KEYS[1])
if count == 1 then redis.call("PEXPIREAT", KEYS[1], ARGV[1]) end
return { count, redis.call("PTTL", KEYS[1]) }
```

```ts
const [count, ttl] = (await redis.eval(script, 1, key, now + window)) as [number, number];

return { count, lastRequest: now + ttl - window };
```

**Cloudflare KV** is not atomic, and is eventually consistent across locations: concurrent attempts get through. Use a Durable Object per key (or a D1 table with the SQL above) instead.

## Runtimes

The same build runs on Node 24+, Deno, Bun, browsers and edge runtimes such as Cloudflare Workers and Vercel Edge: the library uses only web-standard APIs, and the build is platform-neutral ES2022.

## Development

```sh
pnpm install
pnpm check      # typecheck + test (format and lint run from the repo root)
pnpm test       # node --test, no test framework
pnpm build      # tsdown -> dist/
```

## License

[MIT](LICENSE)
