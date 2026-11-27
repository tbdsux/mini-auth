import { getSession } from "../lib/auth";

export default async function Home() {
  const session = await getSession();

  if (!session) {
    return (
      <a href="/login" className="inline-block rounded-md bg-slate-900 px-4 py-2 text-sm text-white hover:bg-slate-700">
        Sign in with GitHub
      </a>
    );
  }

  return (
    <>
      <p className="flex items-center gap-3">
        <img src={session.avatarUrl} alt="" width={40} height={40} className="rounded-full" />
        <span>
          Signed in as <strong>{session.name ?? session.login}</strong> ({session.login})
        </span>
      </p>
      <form action="/logout" method="post">
        <button>Sign out</button>
      </form>
    </>
  );
}
