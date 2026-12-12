import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { OAuth2Client, OAuth2Error } from "@tbdhdev/auth-oauth";
import { type AuthorizationCode, type Grant, OidcProvider } from "@tbdhdev/auth-oidc-provider";
import { createSession } from "@tbdhdev/auth-session";

const ORIGIN = "http://localhost:3000";
const ISSUER = `${ORIGIN}/oidc`;

// shortcut: hard-coded demo users with no password; plug in your real login (e.g. @tbdhdev/auth-password) here.
const users: Record<string, { name: string; email: string }> = {
  alice: { name: "Alice", email: "alice@example.com" },
  bob: { name: "Bob", email: "bob@example.com" },
};

// shortcut: in-memory storage is lost on restart and not shared between instances; use a database with atomic take.
const clients = [{ clientId: "demo", clientSecret: "demo-secret", redirectUris: [`${ORIGIN}/demo/callback`] }];
const codes = new Map<string, AuthorizationCode>();
const refreshTokens = new Map<string, Grant>();

function take<T>(map: Map<string, T>, id: string) {
  const value = map.get(id);

  map.delete(id);

  return value;
}

// shortcut: a new signing key per process; generate one once and load it from a secret in production.
const { privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
const signingKey = { ...(await crypto.subtle.exportKey("jwk", privateKey)), kid: "dev" };
// shortcut: without SESSION_SECRET a random one per process signs everyone out on restart; always set it in production.
const secrets = [process.env.SESSION_SECRET || crypto.randomUUID() + crypto.randomUUID()];
// The identity provider's own login, and the relying party's sign-in checks.
const idp = createSession<{ sub: string; authTime: number }>({ secrets, cookieName: "idp", maxAge: 3600 });
const demoAuth = createSession<{ state: string; codeVerifier: string; nonce?: string }>({
  secrets,
  cookieName: "demo_auth",
  maxAge: 600,
});

const provider = new OidcProvider({
  issuer: ISSUER,
  keys: [signingKey],
  store: {
    getClient: (clientId) => clients.find((client) => client.clientId === clientId),
    saveCode: (id, code) => void codes.set(id, code),
    takeCode: (id) => take(codes, id),
    saveRefreshToken: (id, grant) => void refreshTokens.set(id, grant),
    takeRefreshToken: (id) => take(refreshTokens, id),
  },
  async authenticate(request) {
    const user = await idp.get(request);

    if (user) return user;

    return Response.redirect(`${ORIGIN}/login?next=${encodeURIComponent(request.url)}`, 302);
  },
  claims(sub, scopes) {
    const user = users[sub];

    return {
      ...(scopes.includes("profile") && { name: user?.name }),
      ...(scopes.includes("email") && { email: user?.email, email_verified: true }),
    };
  },
});

const app = new Hono();

// The provider: discovery, /authorize, /token, /revoke, /introspect, /jwks and /userinfo under the issuer's path.
app.all("/oidc/*", (c) => provider.handle(c.req.raw));

// The identity provider's own login page, which /authorize sends signed-out users to.
app.get("/login", (c) => {
  const next = c.req.query("next") ?? "/";
  const buttons = Object.entries(users).map(
    ([sub, user]) => `<button name="sub" value="${sub}">Continue as ${user.name}</button>`,
  );

  return c.html(
    page(
      `<form method="post"><input type="hidden" name="next" value="${escapeHtml(next)}"><p>Pick a demo user:</p><div class="flex gap-2">${buttons.join("")}</div></form>`,
    ),
  );
});

app.post("/login", async (c) => {
  const form = await c.req.formData();
  const sub = String(form.get("sub"));
  const next = URL.parse(String(form.get("next") ?? "/"), ORIGIN);

  // hasOwn: `users.constructor` and the like are not users.
  if (!Object.hasOwn(users, sub)) return c.text("Unknown user", 400);

  c.header("set-cookie", await idp.commit({ sub, authTime: Math.floor(Date.now() / 1000) }));

  // Only return to this server, never to a URL an attacker put in `next`.
  return c.redirect(next?.origin === ORIGIN ? next.href : "/", 303);
});

// A relying party, as a separate app would be: signs in against the provider above with @tbdhdev/auth-oauth.
const demo = new OAuth2Client({ issuer: ISSUER, clientId: "demo", clientSecret: "demo-secret" });
const redirectUri = `${ORIGIN}/demo/callback`;

app.get("/", (c) =>
  c.html(page(`<p><a href="/demo">Sign in to the demo app with @tbdhdev/auth-oidc-provider</a></p>`)),
);

app.get("/demo", async (c) => {
  const { url, state, codeVerifier, nonce } = await demo.authorize({
    redirectUri,
    scopes: ["openid", "profile", "email"],
  });

  c.header("set-cookie", await demoAuth.commit({ state, codeVerifier, nonce }));

  return c.redirect(url, 302);
});

app.get("/demo/callback", async (c) => {
  const checks = await demoAuth.get(c.req.raw);

  if (!checks) return c.text("Sign-in expired, start again", 400);

  c.header("set-cookie", demoAuth.destroy());

  try {
    const tokens = await demo.callback(c.req.url, { redirectUri, ...checks });

    return c.html(
      page(
        `<p>Signed in. Verified id_token claims:</p><pre>${escapeHtml(JSON.stringify(tokens.idTokenClaims, null, 2))}</pre>`,
      ),
    );
  } catch (error) {
    // An error from the provider, a state mismatch (e.g. sign-in started in two tabs) or a failed exchange.
    if (error instanceof OAuth2Error) {
      return c.html(
        page(`<p role="alert">Sign-in failed: ${escapeHtml(error.code)}</p><a href="/demo">Try again</a>`),
        400,
      );
    }

    throw error;
  }
});

function page(body: string) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>@tbdhdev/auth-oidc-provider + Hono</title>
  <!-- shortcut: Tailwind's in-browser build, fine for a demo; build the CSS with the Tailwind CLI in production. -->
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5"></script>
  <style type="text/tailwindcss">${styles}</style>
</head>
<body><main><h1>@tbdhdev/auth-oidc-provider</h1>${body}</main></body>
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

serve({ fetch: app.fetch, port: 3000 }, () => console.log(ORIGIN));
