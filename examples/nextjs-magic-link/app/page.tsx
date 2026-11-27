import { getSession } from "../lib/auth";
import { sendLogin, signInWithCode, signOut } from "./actions";

const errors: Record<string, string> = {
  email: "Enter a valid email.",
  code: "Wrong code.",
  expired: "That link or code expired, was used, or had too many attempts. Request a new one.",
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
      {error && <p role="alert">{errors[error]}</p>}
      {sent ? (
        <form action={signInWithCode}>
          <p>Check the server console for your sign-in link, or type the code from it.</p>
          <input type="hidden" name="id" value={sent} />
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
