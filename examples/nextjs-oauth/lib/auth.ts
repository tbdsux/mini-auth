import { GitHubClient } from "@tbdhdev/auth-oauth/providers/github";
import { createSession } from "@tbdhdev/auth-session";
import { headers } from "next/headers";

export interface Session {
  login: string;
  name: string | null;
  avatarUrl: string;
}

export const github = new GitHubClient({
  clientId: process.env.GITHUB_CLIENT_ID ?? "",
  clientSecret: process.env.GITHUB_CLIENT_SECRET ?? "",
});

// The callback URL is built from config, never from the request, whose host a proxy or the client can change.
export const redirectUri = new URL("/callback", process.env.APP_URL || "http://localhost:3000").href;

// Next.js can load this module more than once, so the dev fallback lives on globalThis to stay the same secret.
const dev = globalThis as { devSessionSecret?: string };

// shortcut: without SESSION_SECRET a random one per process signs everyone out on restart; always set it in production.
const secrets = [process.env.SESSION_SECRET || (dev.devSessionSecret ??= crypto.randomUUID() + crypto.randomUUID())];

export const session = createSession<Session>({ secrets, maxAge: 60 * 60 * 24 * 7 });
// Keeps the checks for the callback in a short-lived encrypted cookie.
export const oauthChecks = createSession<{ state: string; codeVerifier: string }>({
  secrets,
  cookieName: "oauth",
  maxAge: 600,
});

export async function getSession() {
  return session.get(await headers());
}
