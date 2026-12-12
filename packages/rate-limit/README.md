# @tbdhdev/auth-rate-limit

Zero-dependency rate limiting for Node 24+ and edge runtimes: count calls per key, such as sign-in attempts per account, and block once a limit is reached. Storage is pluggable; a memory store is included for a single process.

Opinions: a fixed window, counted from a key's first call. Every call counts, blocked ones included, and blocking never pushes back the end of the window, so a client that keeps retrying is let back in on time. No sliding window, no headers helper: answer `429` with `Retry-After` yourself.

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

Windows end on a whole second, rounded up, so they never end early.

## Storage

`memoryStore()` keeps counts in this process's memory: they are lost on restart, and each instance counts on its own. It drops expired keys whenever it has doubled in size (from 1000 keys), so keys from past windows don't pile up. Keys still inside their window are all kept, at roughly 600 bytes each: a flood of distinct keys, such as random emails at a sign-in form, grows it until their windows end (a million keys is about 600 MB). Where that matters, key by something the attacker can't vary freely, such as the IP, or use a store that caps its own size.

With more than one instance, implement `RateLimitStore` on shared storage. Times are seconds since the epoch:

```ts
interface RateLimitStore {
  /** Adds 1 to `key`'s count in one atomic step. A missing or expired key starts again at 1, expiring at `expiresAt`. */
  increment(key: string, expiresAt: number): Awaitable<{ count: number; expiresAt: number }>;
  delete(key: string): Awaitable<void>;
}
```

`increment` must be atomic. Reading the count and writing it back in two steps lets concurrent attempts all read the same count and all pass.

**Redis**: `INCR`, then `EXPIREAT ... NX` to set the expiry only when the key has none (a new key), in one `MULTI` (Redis 7+; with ioredis):

```ts
const store: RateLimitStore = {
  async increment(key, expiresAt) {
    const [[, count], , [, expiry]] = (await redis
      .multi()
      .incr(key)
      .expireat(key, expiresAt, "NX")
      .expiretime(key)
      .exec()) as [unknown, number][];

    return { count, expiresAt: expiry };
  },
  delete: async (key) => void (await redis.del(key)),
};
```

Redis deletes the key when it expires, so the next `INCR` starts again at 1. Before Redis 7 (no `NX` or `EXPIRETIME`), a Lua script does the same atomically and returns the key's TTL:

```lua
-- KEYS[1] = key, ARGV[1] = expiresAt
local count = redis.call("INCR", KEYS[1])
if count == 1 then redis.call("EXPIREAT", KEYS[1], ARGV[1]) end
return { count, redis.call("TTL", KEYS[1]) }
```

```ts
const [count, ttl] = (await redis.eval(script, 1, key, expiresAt)) as [number, number];

return { count, expiresAt: Math.floor(Date.now() / 1000) + ttl };
```

**SQL** (PostgreSQL, or SQLite 3.35+): one upsert that starts an expired row again at 1. `$3` is the current time, from the app's clock like `expiresAt`:

```sql
CREATE TABLE rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at BIGINT NOT NULL);

INSERT INTO rate_limits (key, count, expires_at) VALUES ($1, 1, $2)
ON CONFLICT (key) DO UPDATE SET
  count = CASE WHEN rate_limits.expires_at <= $3 THEN 1 ELSE rate_limits.count + 1 END,
  expires_at = CASE WHEN rate_limits.expires_at <= $3 THEN excluded.expires_at ELSE rate_limits.expires_at END
RETURNING count, expires_at;
```

```ts
const store: RateLimitStore = {
  async increment(key, expiresAt) {
    const now = Math.floor(Date.now() / 1000);
    const { rows } = await db.query(UPSERT, [key, expiresAt, now]); // UPSERT: the statement above

    // node-postgres returns BIGINT as a string.
    return { count: rows[0].count, expiresAt: Number(rows[0].expires_at) };
  },
  delete: async (key) => void (await db.query("DELETE FROM rate_limits WHERE key = $1", [key])),
};
```

Delete rows with `expires_at` in the past now and then (`DELETE FROM rate_limits WHERE expires_at <= $1`), so the table doesn't keep every key ever seen.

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
