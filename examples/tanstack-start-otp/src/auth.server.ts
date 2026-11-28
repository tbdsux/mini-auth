import { appendResponseHeader, getRequestHeader } from "@tanstack/react-start/server";
import { createSession, type Session } from "@tbdhdev/auth-session";

// shortcut: in-memory, lost on restart; store users in a database, with the TOTP secret encrypted at rest.
export const users = new Map<
  string,
  { secret: string; lastStep: number; recoveryHashes: string[]; failures: number }
>();

// shortcut: without SESSION_SECRET a random one per process signs everyone out on restart; always set it in production.
const secrets = [process.env.SESSION_SECRET || crypto.randomUUID() + crypto.randomUUID()];

export const session = createSession<{ name: string }>({ secrets, maxAge: 60 * 60 * 24 * 7 });
// The TOTP secret waits in an encrypted cookie until the user proves their app has it.
export const enrol = createSession<{ name: string; secret: string }>({ secrets, cookieName: "enrol", maxAge: 10 * 60 });

export function readCookie<T>(cookie: Session<T>) {
  return cookie.get(getRequestHeader("cookie"));
}

export async function writeCookie<T>(cookie: Session<T>, data: T) {
  appendResponseHeader("set-cookie", await cookie.commit(data));
}

export function clearCookie(cookie: Session<unknown>) {
  appendResponseHeader("set-cookie", cookie.destroy());
}
