import { signInWithLink } from "../actions";

// Opening the link only shows this button: email scanners that prefetch links must not use up the token.
export default async function Verify({ searchParams }: { searchParams: Promise<{ token?: string }> }) {
  const { token = "" } = await searchParams;

  return (
    <form action={signInWithLink}>
      <input type="hidden" name="token" value={token} />
      <button autoFocus>Sign in</button>
    </form>
  );
}
