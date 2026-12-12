type Awaitable<T> = T | Promise<T>;

/**
 * Persistence for counts: one record per key, shaped like a row of Better Auth's `rateLimit` table. Times are
 * milliseconds since the epoch.
 */
export interface RateLimitStore {
  /**
   * Adds 1 to `key`'s count in one atomic step. A missing key, or one whose window started `window` or more ago,
   * starts again at 1 with `lastRequest` set to `now`. Returns the count and when its window started.
   */
  increment(key: string, now: number, window: number): Awaitable<{ count: number; lastRequest: number }>;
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
      const now = Date.now();
      const { count, lastRequest } = await store.increment(key, now, window * 1000);
      const end = lastRequest + window * 1000;
      const allowed = count <= limit;

      return {
        allowed,
        remaining: Math.max(0, limit - count),
        // Rounded up to whole seconds, so a client that waits until then is let back in.
        resetAt: Math.ceil(end / 1000),
        // Clamped in case the store's clock runs ahead of this one.
        retryAfter: allowed ? 0 : Math.max(0, Math.ceil((end - now) / 1000)),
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
  // `end` is kept for the sweep: limiters with different windows can share one store.
  const entries = new Map<string, { count: number; lastRequest: number; end: number }>();
  let sweepAt = 1000;

  return {
    increment(key, now, window) {
      // Drop expired keys each time the map doubles: memory stays within twice the live keys, at O(1) amortized.
      if (entries.size >= sweepAt) {
        for (const [k, entry] of entries) if (entry.end <= now) entries.delete(k);

        sweepAt = Math.max(1000, entries.size * 2);
      }

      const entry = entries.get(key);
      const next =
        entry && now - entry.lastRequest < window
          ? { ...entry, count: entry.count + 1 }
          : { count: 1, lastRequest: now, end: now + window };

      entries.set(key, next);

      return { count: next.count, lastRequest: next.lastRequest };
    },
    delete(key) {
      entries.delete(key);
    },
  };
}
