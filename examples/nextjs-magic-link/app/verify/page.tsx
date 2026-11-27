import { signInWithLink } from "../actions";

// Opening the link only shows this button: email scanners that prefetch links must not use up the token.
export default async function Verify({ searchParams }: { searchParams: Promise<{ id?: string; token?: string }> }) {
  const { id = "", token = "" } = await searchParams;

  return (
    <form action={signInWithLink}>
      <input type="hidden" name="id" value={id} />
      <input type="hidden" name="token" value={token} />
      <button autoFocus>Sign in</button>
    </form>
  );
}
