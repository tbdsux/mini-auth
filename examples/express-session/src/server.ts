import express from "express";
import { createSession } from "@tbdhdev/auth-session";

interface Session {
  name: string;
  visits: number;
}

// shortcut: without SESSION_SECRET a random one per process signs everyone out on restart; always set it in production.
const session = createSession<Session>({
  secrets: [process.env.SESSION_SECRET || crypto.randomUUID() + crypto.randomUUID()],
  maxAge: 60 * 60 * 24 * 7,
});
const app = express();

app.use(express.urlencoded());

app.get("/", async (req, res) => {
  const data = await session.get(req);

  if (!data) {
    res.send(
      page(`<form method="post" action="/login">
        <label>Name <input name="name" required maxlength="50" autofocus></label>
        <button>Sign in</button>
      </form>`),
    );

    return;
  }

  data.visits++;
  // Committing again saves the new count and slides the expiry.
  res.append("set-cookie", await session.commit(data));

  res.send(
    page(`<p>Hello ${escapeHtml(data.name)}, this is visit ${data.visits}.</p>
      <form method="post" action="/logout"><button>Sign out</button></form>`),
  );
});

app.post("/login", async (req, res) => {
  const name = String(req.body?.name ?? "").trim();

  if (!name || name.length > 50) {
    res.status(400).send(page("Name must be 1 to 50 characters. <a href='/'>Back</a>"));

    return;
  }

  res.append("set-cookie", await session.commit({ name, visits: 0 }));
  res.redirect(303, "/");
});

app.post("/logout", (_req, res) => {
  res.append("set-cookie", session.destroy());
  res.redirect(303, "/");
});

function page(body: string) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>@tbdhdev/auth-session + Express</title>
  <!-- shortcut: Tailwind's in-browser build, fine for a demo; build the CSS with the Tailwind CLI in production. -->
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5"></script>
  <style type="text/tailwindcss">${styles}</style>
</head>
<body><main><h1>@tbdhdev/auth-session</h1>${body}</main></body>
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
