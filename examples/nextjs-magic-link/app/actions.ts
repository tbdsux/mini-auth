"use server";

import {
  buildLink,
  codeLookup,
  createCode,
  createToken,
  tokenIdentifier,
  verifyCode,
  verifyToken,
} from "@tbdhdev/auth-magic-link";
import { redirect } from "next/navigation";
import {
  APP_URL,
  clearSession,
  countAttempt,
  resetAttempts,
  setSession,
  takeVerification,
  verifications,
} from "../lib/auth";

const TTL = 10 * 60;
const MAX_ATTEMPTS = 5;

function readEmail(form: FormData): string {
  return String(form.get("email") ?? "")
    .trim()
    .toLowerCase();
}

export async function sendLogin(form: FormData) {
  const email = readEmail(form);

  if (!/^[^\s@]+@[^\s@]+$/.test(email)) redirect("/?error=email");

  // One email holds a link and a code: two rows, each usable once.
  const { token, verification: tokenRow } = await createToken({ ttl: TTL, value: email });
  const { code, verification: codeRow } = await createCode({ ttl: TTL, key: email });

  verifications.set(tokenRow.identifier, tokenRow);
  verifications.set(codeRow.identifier, codeRow);

  const link = buildLink(new URL("/verify", APP_URL), token);

  // shortcut: prints the email to the server console; send it with your email provider.
  console.log(`\nEmail to ${email}:\n  Sign in: ${link}\n  Or enter the code ${code}\n`);
  redirect(`/?sent=${encodeURIComponent(email)}`);
}

export async function signInWithCode(form: FormData) {
  const email = readEmail(form);
  const code = String(form.get("code") ?? "").trim();

  // Count the attempt before checking, so guesses are limited even when they race. It counts per email, so a new code
  // doesn't reset it; only a successful sign-in does.
  if (!countAttempt(`login-code:${email}`, MAX_ATTEMPTS, TTL)) redirect("/?error=attempts");

  const { identifier, value } = await codeLookup(email, code);
  // Taking the row is what makes the code single-use: a request that lost a race to it gets nothing.
  const row = takeVerification(identifier, value);

  if (!row || !(await verifyCode(code, row))) redirect(`/?sent=${encodeURIComponent(email)}&error=code`);

  resetAttempts(`login-code:${email}`);
  await setSession({ email });
  redirect("/");
}

export async function signInWithLink(form: FormData) {
  const token = String(form.get("token"));
  // Taking the row is what makes the link single-use: a request that lost a race to it gets nothing.
  const row = takeVerification(await tokenIdentifier(token));

  if (!row || !(await verifyToken(token, row))) redirect("/?error=expired");

  await setSession({ email: row.value });
  redirect("/");
}

export async function signOut() {
  await clearSession();
  redirect("/");
}
