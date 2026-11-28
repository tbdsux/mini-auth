"use server";

import { buildLink, createCode, createToken, verifyCode, verifyToken } from "@tbdhdev/auth-magic-link";
import { redirect } from "next/navigation";
import { APP_URL, clearSession, logins, setSession } from "../lib/auth";

const TTL = 10 * 60;
const MAX_ATTEMPTS = 5;

export async function sendLogin(form: FormData) {
  const email = String(form.get("email") ?? "")
    .trim()
    .toLowerCase();

  if (!/^[^\s@]+@[^\s@]+$/.test(email)) redirect("/?error=email");

  // One record holds both a link token and a typed code; using either deletes it.
  const { token, tokenHash, expiresAt } = await createToken({ ttl: TTL });
  const { code, codeHash } = await createCode({ ttl: TTL });
  const id = crypto.randomUUID();

  logins.set(id, { email, tokenHash, codeHash, expiresAt, attempts: 0 });

  const link = buildLink(new URL("/verify", APP_URL), token, { id });

  // shortcut: prints the email to the server console; send it with your email provider.
  console.log(`\nEmail to ${email}:\n  Sign in: ${link}\n  Or enter the code ${code}\n`);
  redirect(`/?sent=${id}`);
}

export async function signInWithCode(form: FormData) {
  const id = String(form.get("id"));
  const login = logins.get(id);

  if (!login || login.attempts >= MAX_ATTEMPTS) redirect("/?error=expired");

  // Count the attempt before checking, so guesses are limited even when they race.
  login.attempts++;

  if (!(await verifyCode(String(form.get("code") ?? "").trim(), login))) redirect(`/?sent=${id}&error=code`);

  await finish(id, login.email);
}

export async function signInWithLink(form: FormData) {
  const id = String(form.get("id"));
  const login = logins.get(id);

  if (!login || !(await verifyToken(String(form.get("token")), login))) redirect("/?error=expired");

  await finish(id, login.email);
}

export async function signOut() {
  await clearSession();
  redirect("/");
}

async function finish(id: string, email: string) {
  // Deleting is what makes the link and code single-use: a request that lost a race to it stops here.
  if (!logins.delete(id)) redirect("/?error=expired");

  await setSession({ email });
  redirect("/");
}
