import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { generateApiKey, hashApiKey, isApiKey } from "@tbdhdev/auth-api-key";

const ORIGIN = "http://localhost:3000";
const PREFIX = "demo_sk";

// shortcut: an in-memory table keyed by hash, lost on restart and shared by everyone (no accounts); store these rows
// in your database with the owner's user id, and index the hash.
const keys = new Map<string, { id: string; name: string; hint: string }>();

const app = new Hono();

app.get("/", (c) => c.html(page(keyList())));

app.post("/keys", async (c) => {
  const name = String((await c.req.formData()).get("name") ?? "").trim() || "Untitled";
  const { key, hash, hint } = await generateApiKey({ prefix: PREFIX });

  keys.set(hash, { id: crypto.randomUUID(), name, hint });

  // The key is in this response only: the table keeps just its hash.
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

// Revoking is deleting the row: the key's next request finds nothing and gets 401.
app.post("/keys/:id/revoke", (c) => {
  for (const [hash, row] of keys) if (row.id === c.req.param("id")) keys.delete(hash);

  return c.redirect("/", 303);
});

app.get("/api/whoami", async (c) => {
  const key = c.req.header("authorization")?.match(/^Bearer (.+)$/)?.[1];

  // Format, prefix and checksum: typos and other services' keys are turned away before any lookup.
  if (!key || !isApiKey(key, { prefix: PREFIX })) return c.json({ error: "missing or malformed API key" }, 401);

  const row = keys.get(await hashApiKey(key));

  if (!row) return c.json({ error: "unknown or revoked API key" }, 401);

  return c.json({ name: row.name, hint: row.hint });
});

serve({ fetch: app.fetch, port: 3000 }, () => console.log(ORIGIN));

function keyList() {
  const rows = [...keys.values()].map(
    (row) => `<li>
  <span><strong>${escapeHtml(row.name)}</strong> <code>${escapeHtml(row.hint)}</code></span>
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
