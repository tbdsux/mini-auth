import { getSession } from "../lib/auth";
import { sendLogin, signInWithCode, signOut } from "./actions";

const errors: Record<string, string> = {
  email: "Enter a valid email.",
  code: "Wrong or expired code.",
  attempts: "Too many attempts. Wait 10 minutes, then try again.",
  expired: "That link expired or was used. Request a new one.",
};

export default async function Home({ searchParams }: { searchParams: Promise<{ sent?: string; error?: string }> }) {
  const [session, { sent, error }] = await Promise.all([getSession(), searchParams]);

  if (session) {
    return (
      <form action={signOut}>
        <p>Signed in as {session.email}.</p>
        <button>Sign out</button>
      </form>
    );
  }

  return (
    <>
      {error && Object.hasOwn(errors, error) && <p role="alert">{errors[error]}</p>}
      {sent ? (
        <form action={signInWithCode}>
          <p>Check the server console for your sign-in link, or type the code from it.</p>
          <input type="hidden" name="email" value={sent} />
          <label>
            Code <input name="code" inputMode="numeric" autoComplete="one-time-code" required autoFocus />
          </label>{" "}
          <button>Sign in</button>
        </form>
      ) : (
        <form action={sendLogin}>
          <label>
            Email <input name="email" type="email" autoComplete="email" required autoFocus />
          </label>{" "}
          <button>Email me a sign-in link</button>
        </form>
      )}
    </>
  );
}
