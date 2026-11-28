import { nextSession } from "@tbdhdev/auth-session/next";
import { cookies } from "next/headers";

interface Login {
  email: string;
  tokenHash: string;
  codeHash: string;
  expiresAt: Date;
  attempts: number;
}

// Next.js can load this module more than once, so dev state lives on globalThis to stay shared.
const dev = globalThis as { logins?: Map<string, Login>; devSessionSecret?: string };

// shortcut: in-memory, lost on restart, and expired records are never swept; use a database with a TTL.
export const logins = (dev.logins ??= new Map());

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
