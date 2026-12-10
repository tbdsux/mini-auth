type Awaitable<T> = T | Promise<T>;

/** Persistence for counts. Times are in seconds since the epoch. */
export interface RateLimitStore {
  /**
   * Adds 1 to `key`'s count in one atomic step. A missing or expired key starts again at 1, expiring at
   * `expiresAt`. Returns the count and its expiry.
   */
  increment(key: string, expiresAt: number): Awaitable<{ count: number; expiresAt: number }>;
  delete(key: string): Awaitable<void>;
}

export interface RateLimitOptions {
  /** Calls allowed per window: the `limit`-th is allowed, the next is blocked. A positive integer. */
  limit: number;
  /** Window length in seconds. */
  window: number;
  store: RateLimitStore;
}

export interface RateLimitResult {
  allowed: boolean;
  /** Calls left in this window. */
  remaining: number;
  /** When the window ends and the count starts again, in seconds since the epoch. */
  resetAt: number;
  /** Seconds until `resetAt` when blocked, for a `Retry-After` header; 0 when allowed. */
  retryAfter: number;
}

export interface RateLimiter {
  /** Counts a call against `key`, blocked ones included. */
  consume(key: string): Promise<RateLimitResult>;
  /** Clears `key`'s count, e.g. after a successful sign-in. */
  reset(key: string): Promise<void>;
}

/** A fixed-window limiter: at most `limit` calls per key, counted from the first call, for `window` seconds. */
export function rateLimit({ limit, window, store }: RateLimitOptions): RateLimiter {
  if (!Number.isInteger(limit) || limit < 1) throw new Error("limit must be a positive integer");

  if (!(window > 0) || !Number.isFinite(window)) throw new Error("window must be a positive number of seconds");

  return {
    async consume(key) {
      const now = Date.now() / 1000;
      // Whole seconds, as Redis's EXPIREAT needs; rounded up so a window is never shorter than asked.
      const { count, expiresAt } = await store.increment(key, Math.ceil(now + window));
      const allowed = count <= limit;

      return {
        allowed,
        remaining: Math.max(0, limit - count),
        resetAt: expiresAt,
        // Clamped in case the store's clock runs ahead of this one.
        retryAfter: allowed ? 0 : Math.max(0, Math.ceil(expiresAt - now)),
      };
    },
    async reset(key) {
      await store.delete(key);
    },
  };
}

/** Keeps counts in a Map in this process's memory. */
export function memoryStore(): RateLimitStore {
  // shortcut: one process's memory, lost on restart and not shared; with several instances use a shared store (Redis, SQL).
  const entries = new Map<string, { count: number; expiresAt: number }>();
  let sweepAt = 1000;

  return {
    increment(key, expiresAt) {
      const now = Date.now() / 1000;

      // Drop expired keys each time the map doubles: memory stays within twice the live keys, at O(1) amortized.
      if (entries.size >= sweepAt) {
        for (const [k, entry] of entries) if (entry.expiresAt <= now) entries.delete(k);

        sweepAt = Math.max(1000, entries.size * 2);
      }

      const entry = entries.get(key);
      const next =
        entry && entry.expiresAt > now
          ? { count: entry.count + 1, expiresAt: entry.expiresAt }
          : { count: 1, expiresAt };

      entries.set(key, next);

      return next;
    },
    delete(key) {
      entries.delete(key);
    },
  };
}
