import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { generateApiKey, hashApiKey, isApiKey, type ApiKeyRow } from "@tbdhdev/auth-api-key";

const ORIGIN = "http://localhost:3000";
const PREFIX = "demo_sk";

// Better Auth's `apikey` columns this demo uses; the rest have database defaults.
type Row = ApiKeyRow & { referenceId: string; name: string; enabled: boolean; expiresAt: Date | null };

// shortcut: an in-memory `apikey` table, lost on restart and shared by everyone (no accounts, so every row's owner is
// one demo user); insert these rows into your database with the signed-in user's id, and index the `key` column.
const apikeys: Row[] = [];
const DEMO_USER = "demo-user";

const app = new Hono();

app.get("/", (c) => c.html(page(keyList())));

app.post("/keys", async (c) => {
  const name = String((await c.req.formData()).get("name") ?? "").trim() || "Untitled";
  const { key, apikey } = await generateApiKey({ prefix: PREFIX });

  apikeys.push({ ...apikey, referenceId: DEMO_USER, name, enabled: true, expiresAt: null });

  // The key is in this response only: the table keeps just its hash, in the `key` column.
  return c.html(
    page(`<div role="status">
  <p>Copy your new key now. It won't be shown again.</p>
  <pre>${key}</pre>
  <p>Try it:</p>
  <pre>curl -H "Authorization: Bearer ${key}" ${ORIGIN}/api/whoami</pre>
</div>
${keyList()}`),
  );
});

// Revoking deletes the row (or set `enabled` to false to keep it): the key's next request finds nothing and gets 401.
app.post("/keys/:id/revoke", (c) => {
  const index = apikeys.findIndex((row) => row.id === c.req.param("id") && row.referenceId === DEMO_USER);

  if (index !== -1) apikeys.splice(index, 1);

  return c.redirect("/", 303);
});

app.get("/api/whoami", async (c) => {
  const key = c.req.header("authorization")?.match(/^Bearer (.+)$/)?.[1];

  // Format, prefix and checksum: typos and other services' keys are turned away before any lookup.
  if (!key || !isApiKey(key, { prefix: PREFIX })) return c.json({ error: "missing or malformed API key" }, 401);

  const hash = await hashApiKey(key);
  const row = apikeys.find((entry) => entry.key === hash);

  if (!row || !row.enabled || (row.expiresAt && row.expiresAt <= new Date())) {
    return c.json({ error: "unknown, revoked, disabled or expired API key" }, 401);
  }

  return c.json({ name: row.name, start: row.start });
});

serve({ fetch: app.fetch, port: 3000 }, () => console.log(ORIGIN));

function keyList() {
  const rows = apikeys.map(
    (row) => `<li>
  <span><strong>${escapeHtml(row.name)}</strong> <code>${escapeHtml(row.start)}…</code></span>
  <form method="post" action="/keys/${row.id}/revoke"><button>Revoke</button></form>
</li>`,
  );

  return `<form method="post" action="/keys">
  <label>Key name <input name="name" placeholder="CI deploys" maxlength="50" required></label>
  <button>Create key</button>
</form>
<h2>Your keys</h2>
${rows.length ? `<ul>${rows.join("")}</ul>` : "<p>No keys yet.</p>"}`;
}

function page(body: string) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>@tbdhdev/auth-api-key + Hono</title>
  <!-- shortcut: Tailwind's in-browser build, fine for a demo; build the CSS with the Tailwind CLI in production. -->
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5"></script>
  <style type="text/tailwindcss">${styles}</style>
</head>
<body><main><h1>@tbdhdev/auth-api-key</h1>${body}</main></body>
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
  ul {
    @apply divide-y divide-slate-200;
  }
  li {
    @apply flex items-center justify-between gap-3 py-2 text-sm;
  }
  code {
    @apply rounded bg-slate-100 px-1 text-xs;
  }
  pre {
    @apply rounded-md bg-white p-3 text-xs break-all whitespace-pre-wrap ring-1 ring-green-200;
  }
  [role="status"] {
    @apply space-y-3 rounded-md bg-green-50 p-4 text-sm text-green-800;
  }
}
`;
