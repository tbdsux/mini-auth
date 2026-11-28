import { appendResponseHeader, getRequestHeader } from "@tanstack/react-start/server";
import type { Credential } from "@tbdhdev/auth-passkey";
import { createSession, type Session } from "@tbdhdev/auth-session";

// The browser checks the passkey against this exact origin; rpId is its host name.
export const ORIGIN = process.env.ORIGIN || "http://localhost:3000";
export const rpId = new URL(ORIGIN).hostname;

// shortcut: in-memory, lost on restart; store passkeys in a database, looked up by credential id.
export const passkeys = new Map<string, Credential & { userId: string; name: string }>();

// Challenges handed out and not used yet. The cookie is the client's to replay, so deleting from here is what makes
// each challenge single-use. shortcut: abandoned challenges are never swept; use a store with a TTL.
export const openChallenges = new Set<string>();

// shortcut: without SESSION_SECRET a random one per process signs everyone out on restart; always set it in production.
const secrets = [process.env.SESSION_SECRET || crypto.randomUUID() + crypto.randomUUID()];

export const session = createSession<{ name: string }>({ secrets, maxAge: 60 * 60 * 24 * 7 });
// A challenge is good for one attempt within five minutes. Registration and sign-in use separate cookies, so one
// flow's challenge can never be read as the other's.
export const registrationChallenge = createSession<{ challenge: string; userId: string; name: string }>({
  secrets,
  cookieName: "registration",
  maxAge: 5 * 60,
});
export const signInChallenge = createSession<{ challenge: string }>({ secrets, cookieName: "sign_in", maxAge: 5 * 60 });

export function readCookie<T>(cookie: Session<T>) {
  return cookie.get(getRequestHeader("cookie"));
}

export async function writeCookie<T>(cookie: Session<T>, data: T) {
  appendResponseHeader("set-cookie", await cookie.commit(data));
}

export function clearCookie(cookie: Session<unknown>) {
  appendResponseHeader("set-cookie", cookie.destroy());
}
