import type { Verification } from "@tbdhdev/auth-magic-link";
import { nextSession } from "@tbdhdev/auth-session/next";
import { cookies } from "next/headers";

// Next.js can load this module more than once, so dev state lives on globalThis to stay shared.
const dev = globalThis as {
  verifications?: Map<string, Verification>;
  attempts?: Map<string, { count: number; resetAt: number }>;
  devSessionSecret?: string;
};

// shortcut: in-memory, lost on restart, and expired rows are never swept; use a `verification` table in a database.
// Keyed by `identifier`, unique here: a token's is its hash, and a new code replaces the email's previous one.
export const verifications = (dev.verifications ??= new Map());

/** Stands in for `DELETE FROM verification WHERE identifier = ? [AND value = ?] RETURNING *`: only one caller gets the row. */
export function takeVerification(identifier: string, value?: string): Verification | undefined {
  const row = verifications.get(identifier);

  if (!row || (value !== undefined && row.value !== value)) return undefined;

  verifications.delete(identifier);

  return row;
}

// shortcut: attempt counts in this process's memory, never swept; use @tbdhdev/auth-rate-limit with a shared store.
const attempts = (dev.attempts ??= new Map());

/** Counts an attempt against `key`: false once there have been more than `limit` in `window` seconds. */
export function countAttempt(key: string, limit: number, window: number): boolean {
  const now = Date.now();
  const entry = attempts.get(key);
  const current = entry && entry.resetAt > now ? entry : { count: 0, resetAt: now + window * 1000 };

  current.count++;
  attempts.set(key, current);

  return current.count <= limit;
}

/** Clears `key`'s count after a successful sign-in, so only failures add up. */
export function resetAttempts(key: string): void {
  attempts.delete(key);
}

// shortcut: without SESSION_SECRET a random one per process signs everyone out on restart; always set it in production.
export const {
  get: getSession,
  commit: setSession,
  destroy: clearSession,
} = nextSession<{ email: string }>({
  secrets: [process.env.SESSION_SECRET || (dev.devSessionSecret ??= crypto.randomUUID() + crypto.randomUUID())],
  maxAge: 60 * 60 * 24 * 7,
  cookies,
});

// Links are built from config, never from the request's Host header, which an attacker can set.
export const APP_URL = process.env.APP_URL || "http://localhost:3000";
