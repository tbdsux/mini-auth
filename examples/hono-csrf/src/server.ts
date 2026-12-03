import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { verifyOrigin } from "@tbdhdev/auth-csrf";

const ORIGIN = "http://localhost:3000";
// Another port is another origin, but the same site: SameSite=Lax cookies would still be sent from it.
const ATTACKER = "http://localhost:3001";

// shortcut: one in-memory account and no sign-in; a real app finds the user from its session cookie.
let email = "ada@example.com";

const app = new Hono();

// Every state-changing request must come from this origin; GET, HEAD and OPTIONS pass.
app.use(async (c, next) =>
  verifyOrigin(c.req.raw)
    ? next()
    : c.html(page(`<p role="alert">Cross-origin request blocked.</p><a href="${ORIGIN}">Back</a>`), 403),
);

app.get("/", (c) =>
  c.html(
    page(`<p>Signed in as <strong>${escapeHtml(email)}</strong>.</p>
<form method="post" action="/email">
  <label>New email <input type="email" name="email" required></label>
  <button>Change email</button>
</form>
<p>Then open the <a href="${ATTACKER}">attacker's page</a> and press its button.</p>`),
  ),
);

app.post("/email", async (c) => {
  const value = (await c.req.formData()).get("email");

  if (typeof value === "string" && value) email = value;

  return c.redirect("/", 303);
});

// Any other site the user visits while signed in. Its form posts to the app above.
const attacker = new Hono();

attacker.get("/", (c) =>
  c.html(
    page(`<p>You won a prize!</p>
<form method="post" action="${ORIGIN}/email">
  <input type="hidden" name="email" value="attacker@evil.example">
  <button>Claim it</button>
</form>
<p>The button posts <code>email=attacker@evil.example</code> to ${ORIGIN}/email.</p>`),
  ),
);

serve({ fetch: app.fetch, port: 3000 }, () => console.log(ORIGIN));
serve({ fetch: attacker.fetch, port: 3001 }, () => console.log(`${ATTACKER} (attacker)`));

function page(body: string) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>@tbdhdev/auth-csrf + Hono</title>
  <!-- shortcut: Tailwind's in-browser build, fine for a demo; build the CSS with the Tailwind CLI in production. -->
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5"></script>
  <style type="text/tailwindcss">${styles}</style>
</head>
<body><main><h1>@tbdhdev/auth-csrf</h1>${body}</main></body>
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
  input:not([type="hidden"]) {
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
