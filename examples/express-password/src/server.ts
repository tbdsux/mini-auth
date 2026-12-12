import express from "express";
import { hash, needsRehash, verify } from "@tbdhdev/auth-password";
import { createSession } from "@tbdhdev/auth-session";

// shortcut: in-memory users are lost on restart; use a database.
const users = new Map<string, { passwordHash: string }>();
// Verified against when the email is unknown, so a missing account takes as long as a wrong password.
const dummyHash = await hash(crypto.randomUUID());
// shortcut: without SESSION_SECRET a random one per process signs everyone out on restart; always set it in production.
const session = createSession<{ email: string }>({
  secrets: [process.env.SESSION_SECRET || crypto.randomUUID() + crypto.randomUUID()],
  maxAge: 60 * 60 * 24 * 7,
});
const app = express();

app.use(express.urlencoded());

app.get("/", async (req, res) => {
  const user = await session.get(req);

  if (user) {
    res.send(
      page(`<p>Signed in as ${escapeHtml(user.email)}.</p>
        <form method="post" action="/logout"><button>Sign out</button></form>`),
    );

    return;
  }

  res.send(page(`${form("/signup", "Sign up", "new-password")}${form("/login", "Sign in", "current-password")}`));
});

app.post("/signup", async (req, res) => {
  const { email, password } = credentials(req);

  if (!email || password.length < 8 || password.length > 256) {
    res.status(400).send(page("Enter an email and a password of 8 to 256 characters. <a href='/'>Back</a>"));

    return;
  }

  const passwordHash = await hash(password);

  // Checked after the last await, right before saving, so two sign-ups can't both claim the email.
  if (users.has(email)) {
    res.status(400).send(page("That email is taken. <a href='/'>Back</a>"));

    return;
  }

  users.set(email, { passwordHash });
  await signIn(res, email);
});

app.post("/login", async (req, res) => {
  const { email, password } = credentials(req);
  const user = users.get(email);
  const ok = await verify(password, user?.passwordHash ?? dummyHash);

  if (!user || !ok) {
    res.status(401).send(page("Wrong email or password. <a href='/'>Back</a>"));

    return;
  }

  // Upgrades hashes made with older settings, now that we know the password.
  if (needsRehash(user.passwordHash)) user.passwordHash = await hash(password);

  await signIn(res, email);
});

app.post("/logout", (_req, res) => {
  res.append("set-cookie", session.destroy());
  res.redirect(303, "/");
});

function credentials(req: express.Request) {
  return {
    email: String(req.body?.email ?? "")
      .trim()
      .toLowerCase(),
    password: String(req.body?.password ?? ""),
  };
}

async function signIn(res: express.Response, email: string) {
  res.append("set-cookie", await session.commit({ email }));
  res.redirect(303, "/");
}

function form(action: string, label: string, autocomplete: string) {
  return `<form method="post" action="${action}">
    <h2>${label}</h2>
    <label>Email <input name="email" type="email" required autocomplete="email"></label>
    <label>Password <input name="password" type="password" required minlength="8" autocomplete="${autocomplete}"></label>
    <button>${label}</button>
  </form>`;
}

function page(body: string) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>@tbdhdev/auth-password + Express</title>
  <!-- shortcut: Tailwind's in-browser build, fine for a demo; build the CSS with the Tailwind CLI in production. -->
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5"></script>
  <style type="text/tailwindcss">${styles}</style>
</head>
<body><main><h1>@tbdhdev/auth-password</h1>${body}</main></body>
</html>`;
}

const styles = `
@layer base {
  body {
    @apply min-h-screen bg-slate-100 px-4 py-12 text-slate-900 antialiased;
  }
  main {
    @apply mx-auto max-w-md space-y-6 rounded-xl bg-white p-8 shadow-sm ring-1 ring-slate-200;
  }
  h1 {
    @apply text-xl font-semibold;
  }
  h2 {
    @apply font-semibold;
  }
  form {
    @apply space-y-3;
  }
  label {
    @apply block text-sm font-medium text-slate-700;
  }
  input:not([type="hidden"]) {
    @apply mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm focus:border-slate-500 focus:ring-2 focus:ring-slate-200 focus:outline-none;
  }
  button {
    @apply cursor-pointer rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700;
  }
  a {
    @apply font-medium text-blue-600 underline-offset-4 hover:underline;
  }
  pre {
    @apply overflow-x-auto rounded-md bg-slate-50 p-3 text-xs ring-1 ring-slate-200;
  }
  [role="alert"] {
    @apply rounded-md bg-red-50 px-3 py-2 text-sm text-red-700;
  }
}
`;

function escapeHtml(text: string) {
  return text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

app.listen(3000, () => console.log("http://localhost:3000"));
