import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { memoryStore, rateLimit } from "@tbdhdev/auth-rate-limit";

const ORIGIN = "http://localhost:3000";

// shortcut: one hard-coded account with a plain-text password; store a hash (e.g. @tbdhdev/auth-password) instead.
const USER = { username: "ada", password: "lovelace" };

// shortcut: memoryStore() lives in this process and is lost on restart; with several instances use a shared store (Redis, SQL).
const limiter = rateLimit({ limit: 3, window: 60, store: memoryStore() });

const app = new Hono();

app.get("/", (c) => c.html(page(form())));

app.post("/login", async (c) => {
  const body = await c.req.formData();
  const username = String(body.get("username") ?? "")
    .trim()
    .toLowerCase();
  const password = String(body.get("password") ?? "");
  // Counted before the password is checked, so a blocked attacker learns nothing even from the right password.
  const result = await limiter.consume(`login:${username}`);

  if (!result.allowed) {
    c.header("retry-after", String(result.retryAfter));

    return c.html(
      page(`<p role="alert">Too many attempts for ${escapeHtml(username)}. Try again in ${result.retryAfter} seconds.</p>
<a href="/">Back</a>`),
      429,
    );
  }

  if (username !== USER.username || password !== USER.password) {
    const left = `${result.remaining} attempt${result.remaining === 1 ? "" : "s"} left this minute`;

    return c.html(page(`<p role="alert">Wrong username or password. ${left}.</p>${form(username)}`), 401);
  }

  // Signed in: the next wrong password starts a fresh count.
  await limiter.reset(`login:${username}`);

  return c.html(page(`<p>Signed in as <strong>${escapeHtml(username)}</strong>.</p><a href="/">Sign in again</a>`));
});

serve({ fetch: app.fetch, port: 3000 }, () => console.log(ORIGIN));

function form(username = "") {
  return `<form method="post" action="/login">
  <label>Username <input name="username" value="${escapeHtml(username)}" autocomplete="username" required></label>
  <label>Password <input type="password" name="password" autocomplete="current-password" required></label>
  <button>Sign in</button>
</form>
<p>The demo account is <code>${USER.username}</code> / <code>${USER.password}</code>. Three wrong passwords in a minute block it.</p>`;
}

function page(body: string) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>@tbdhdev/auth-rate-limit + Hono</title>
  <!-- shortcut: Tailwind's in-browser build, fine for a demo; build the CSS with the Tailwind CLI in production. -->
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5"></script>
  <style type="text/tailwindcss">${styles}</style>
</head>
<body><main><h1>@tbdhdev/auth-rate-limit</h1>${body}</main></body>
</html>`;
}

function escapeHtml(text: string) {
  return text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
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
  form {
    @apply space-y-3;
  }
  label {
    @apply block text-sm font-medium text-slate-700;
  }
  input {
    @apply mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm focus:border-slate-500 focus:ring-2 focus:ring-slate-200 focus:outline-none;
  }
  button {
    @apply cursor-pointer rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700;
  }
  a {
    @apply font-medium text-blue-600 underline-offset-4 hover:underline;
  }
  code {
    @apply rounded bg-slate-100 px-1 text-xs;
  }
  [role="alert"] {
    @apply rounded-md bg-red-50 px-3 py-2 text-sm text-red-700;
  }
}
`;
