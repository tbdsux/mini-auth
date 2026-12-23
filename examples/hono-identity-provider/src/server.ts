import { serve } from "@hono/node-server";
import { type Context, Hono } from "hono";
import { verifyOrigin } from "@tbdhdev/auth-csrf";
import { type IdTokenClaims, OAuth2Client, OAuth2Error } from "@tbdhdev/auth-oauth";
import {
  type AuthorizationCode,
  type Client,
  type DeviceCode,
  type Grant,
  OidcProvider,
  type PushedRequest,
} from "@tbdhdev/auth-oidc-provider";
import { generateSecret, otpauthUri, verifyTotp } from "@tbdhdev/auth-otp";
import { hash, needsRehash, verify } from "@tbdhdev/auth-password";
import { memoryStore, rateLimit } from "@tbdhdev/auth-rate-limit";
import { createSession } from "@tbdhdev/auth-session";

const ORIGIN = "http://localhost:3000";
const ISSUER = `${ORIGIN}/oidc`;

interface User {
  id: string;
  email: string;
  passwordHash: string;
  /** Set once the user turns on two-step sign-in. */
  totpSecret?: string;
  /** The last TOTP step accepted, so a code cannot be used twice. */
  lastStep: number;
  /** A secret being set up, not yet confirmed with a code. */
  pendingSecret?: string;
}

// shortcut: in-memory storage is lost on restart and not shared between instances; use a database with atomic take.
const users = new Map<string, User>();
const codes = new Map<string, AuthorizationCode>();
const refreshTokens = new Map<string, Grant>();
const devices = new Map<string, DeviceCode>();
const pushed = new Map<string, PushedRequest>();

// shortcut: a hard-coded client secret; register clients in a database and keep secrets out of the code.
const clients: Client[] = [
  {
    clientId: "demo",
    clientSecret: "demo-secret",
    redirectUris: [`${ORIGIN}/demo/callback`],
    postLogoutRedirectUris: [`${ORIGIN}/`],
  },
  // The CLI in src/cli.ts: public, and signs in with the device flow.
  { clientId: "cli", redirectUris: [], deviceAuthorization: true },
];

function take<T>(map: Map<string, T>, id: string) {
  const value = map.get(id);

  map.delete(id);

  return value;
}

function userById(id: string) {
  return [...users.values()].find((user) => user.id === id);
}

// Compared against on unknown emails, so a wrong email takes as long as a wrong password.
const dummyHash = await hash(crypto.randomUUID());

// shortcut: in-memory counters; with several instances, use a shared store such as Redis (see the rate-limit README).
const signInLimit = rateLimit({ limit: 5, window: 15 * 60, store: memoryStore() });
const deviceLimit = rateLimit({ limit: 10, window: 15 * 60, store: memoryStore() });

// shortcut: a new signing key per process; generate one once and load it from a secret in production.
const { privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
const signingKey = { ...(await crypto.subtle.exportKey("jwk", privateKey)), kid: "dev" };
// shortcut: without SESSION_SECRET a random one per process signs everyone out on restart; always set it in production.
const secrets = [process.env.SESSION_SECRET || crypto.randomUUID() + crypto.randomUUID()];
// The identity provider's own sign-in, and the half-done sign-in waiting for a TOTP code.
const idp = createSession<{ sub: string; authTime: number }>({ secrets, cookieName: "idp", maxAge: 8 * 3600 });
const idpPending = createSession<{ sub: string; next: string }>({ secrets, cookieName: "idp_pending", maxAge: 300 });

const provider = new OidcProvider({
  issuer: ISSUER,
  keys: [signingKey],
  store: {
    getClient: (clientId) => clients.find((client) => client.clientId === clientId),
    saveCode: (id, code) => void codes.set(id, code),
    takeCode: (id) => take(codes, id),
    saveRefreshToken: (id, grant) => void refreshTokens.set(id, grant),
    takeRefreshToken: (id) => take(refreshTokens, id),
    saveDeviceCode: (id, code) => void devices.set(id, code),
    getDeviceCode: (id) => devices.get(id),
    takeDeviceCode: (id) => take(devices, id),
    savePushedRequest: (id, request) => void pushed.set(id, request),
    getPushedRequest: (id) => pushed.get(id),
    deletePushedRequest: (id) => void pushed.delete(id),
  },
  async authenticate(request) {
    const session = await idp.get(request);

    if (session) return session;

    return Response.redirect(`${ORIGIN}/login?next=${encodeURIComponent(request.url)}`, 302);
  },
  claims(sub, scopes) {
    const user = userById(sub);

    return scopes.includes("email") ? { email: user?.email, email_verified: false } : {};
  },
  deviceVerificationUri: `${ORIGIN}/device`,
  async logout(request, { sub, redirectUri = "/" }) {
    const session = await idp.get(request);

    // Sign out without asking only when the id_token_hint names this user; otherwise any site could sign them out.
    if (session && session.sub !== sub) {
      return html(
        page(
          `<p>Sign out of the identity provider?</p><form method="post" action="/signout"><input type="hidden" name="next" value="${escapeHtml(redirectUri)}"><button>Sign out</button></form>`,
        ),
      );
    }

    return new Response(null, { status: 303, headers: { location: redirectUri, "set-cookie": idp.destroy() } });
  },
});

const app = new Hono();

// The identity provider's own forms only accept same-origin posts. /oidc/* is left out: other sites post there.
app.use(async (c, next) => {
  if (!c.req.path.startsWith("/oidc/") && !verifyOrigin(c.req.raw)) return c.text("Cross-site request blocked", 403);

  await next();
});

// The provider: discovery, /authorize, /par, /token, /device_authorization, /revoke, /introspect, /userinfo, /logout.
app.all("/oidc/*", (c) => provider.handle(c.req.raw));

app.get("/", async (c) => {
  const session = await idp.get(c.req.raw);
  const user = session && userById(session.sub);
  const demoUser = await demoSession.get(c.req.raw);

  const demoPart = demoUser
    ? `<p>Signed in to the demo app. Verified id_token claims:</p><pre>${escapeHtml(JSON.stringify(demoUser.claims, null, 2))}</pre><form method="post" action="/demo/logout"><button>Sign out everywhere</button></form>`
    : `<p><a href="/demo">Sign in to the demo app</a></p>`;

  const idpPart = user
    ? `<p>Signed in to the identity provider as ${escapeHtml(user.email)}. <a href="/account">Account</a></p><form method="post" action="/signout"><button>Sign out of the identity provider</button></form>`
    : `<p>Not signed in to the identity provider. <a href="/login">Sign in</a> or <a href="/signup">create an account</a>.</p>`;

  return c.html(
    page(
      `<h2>Demo app</h2>${demoPart}<h2>Identity provider</h2>${idpPart}<h2>CLI</h2><p>Run <code>pnpm cli</code> in another terminal to sign in a command-line app with the device flow.</p>`,
    ),
  );
});

app.get("/signup", (c) =>
  c.html(
    page(
      `<h2>Create an account</h2><form method="post">${hiddenNext(c)}${emailAndPassword("new-password")}<button>Create account</button></form><p><a href="/login${nextQuery(c)}">Sign in instead</a></p>`,
    ),
  ),
);

app.post("/signup", async (c) => {
  const form = await c.req.formData();
  const email = String(form.get("email") ?? "")
    .trim()
    .toLowerCase();
  const password = String(form.get("password") ?? "");

  if (!email.includes("@") || password.length < 8) {
    return c.html(page(`<p role="alert">Enter an email and a password of 8 or more characters.</p>`), 400);
  }

  const passwordHash = await hash(password);

  // Checked after the last await, right before saving, so two sign-ups can't both claim the email.
  // shortcut: this tells anyone which emails have accounts; a real sign-up confirms by email instead.
  if (users.has(email)) return c.html(page(`<p role="alert">That email already has an account.</p>`), 409);

  const user: User = { id: crypto.randomUUID(), email, passwordHash, lastStep: -1 };

  users.set(email, user);

  return signedIn(c, user, String(form.get("next") ?? "/account"));
});

app.get("/login", (c) =>
  c.html(
    page(
      `<h2>Sign in</h2><form method="post">${hiddenNext(c)}${emailAndPassword("current-password")}<button>Sign in</button></form><p><a href="/signup${nextQuery(c)}">Create an account</a></p>`,
    ),
  ),
);

app.post("/login", async (c) => {
  const form = await c.req.formData();
  const email = String(form.get("email") ?? "")
    .trim()
    .toLowerCase();
  const password = String(form.get("password") ?? "");
  const next = String(form.get("next") ?? "/");
  // Counted before the password is checked, so guesses are limited whether they are right or wrong.
  const limit = await signInLimit.consume(`password:${email}`);

  if (!limit.allowed) return tooMany(c, limit.retryAfter);

  const user = users.get(email);
  const valid = await verify(password, user?.passwordHash ?? dummyHash);

  if (!user || !valid) {
    return c.html(
      page(`<p role="alert">Wrong email or password. ${limit.remaining} tries left.</p><a href="/login">Try again</a>`),
      401,
    );
  }

  await signInLimit.reset(`password:${email}`);

  if (needsRehash(user.passwordHash)) user.passwordHash = await hash(password);

  if (!user.totpSecret) return signedIn(c, user, next);

  c.header("set-cookie", await idpPending.commit({ sub: user.id, next }));

  return c.redirect("/login/totp", 303);
});

app.get("/login/totp", (c) =>
  c.html(
    page(
      `<h2>Two-step sign-in</h2><form method="post"><label>Code from your authenticator app<input name="code" inputmode="numeric" autocomplete="one-time-code" required></label><button>Continue</button></form>`,
    ),
  ),
);

app.post("/login/totp", async (c) => {
  const pending = await idpPending.get(c.req.raw);
  const user = pending && userById(pending.sub);

  if (!pending || !user?.totpSecret) return c.redirect("/login", 303);

  const limit = await signInLimit.consume(`totp:${user.id}`);

  if (!limit.allowed) return tooMany(c, limit.retryAfter);

  const step = await verifyTotp(String((await c.req.formData()).get("code") ?? ""), user.totpSecret);

  // A step at or before the last accepted one is a replayed code.
  if (step === null || step <= user.lastStep) {
    return c.html(
      page(`<p role="alert">Wrong code. ${limit.remaining} tries left.</p><a href="/login/totp">Try again</a>`),
      401,
    );
  }

  user.lastStep = step;
  await signInLimit.reset(`totp:${user.id}`);
  c.header("set-cookie", idpPending.destroy(), { append: true });

  return signedIn(c, user, pending.next);
});

app.post("/signout", async (c) => {
  const next = String((await c.req.formData()).get("next") ?? "/");

  c.header("set-cookie", idp.destroy());

  return c.redirect(sameOrigin(next), 303);
});

app.get("/account", async (c) => {
  const user = await currentUser(c);

  if (!user) return c.redirect("/login?next=/account", 302);

  if (user.totpSecret) {
    return c.html(page(`<h2>${escapeHtml(user.email)}</h2><p>Two-step sign-in is on.</p><a href="/">Home</a>`));
  }

  // A fresh secret until a code confirms the user saved it.
  user.pendingSecret ??= generateSecret();

  const uri = otpauthUri({ secret: user.pendingSecret, issuer: "Identity provider demo", account: user.email });

  return c.html(
    page(
      `<h2>${escapeHtml(user.email)}</h2><p>Turn on two-step sign-in: add this key to your authenticator app, then enter the code it shows.</p><pre>${escapeHtml(user.pendingSecret)}</pre><p class="text-xs break-all">${escapeHtml(uri)}</p><form method="post" action="/account/totp"><label>Code<input name="code" inputmode="numeric" autocomplete="one-time-code" required></label><button>Turn on</button></form><a href="/">Home</a>`,
    ),
  );
});

app.post("/account/totp", async (c) => {
  const user = await currentUser(c);

  if (!user?.pendingSecret) return c.redirect("/account", 303);

  const step = await verifyTotp(String((await c.req.formData()).get("code") ?? ""), user.pendingSecret);

  if (step === null) return c.html(page(`<p role="alert">Wrong code.</p><a href="/account">Try again</a>`), 400);

  user.totpSecret = user.pendingSecret;
  user.pendingSecret = undefined;
  user.lastStep = step;

  return c.redirect("/account", 303);
});

// The device flow's verification page: the user types the code their CLI shows, then approves it.
app.get("/device", async (c) => {
  const user = await currentUser(c);
  const userCode = c.req.query("user_code");

  if (!user) return c.redirect(`/login?next=${encodeURIComponent(c.req.url)}`, 302);

  if (!userCode) {
    return c.html(
      page(
        `<h2>Connect a device</h2><form><label>Code shown on your device<input name="user_code" autocomplete="off" required></label><button>Continue</button></form>`,
      ),
    );
  }

  // User codes are short, so lookups are limited per user, or one account could guess other people's codes.
  const limit = await deviceLimit.consume(user.id);

  if (!limit.allowed) return tooMany(c, limit.retryAfter);

  const request = await provider.deviceRequest(userCode);

  if (!request) {
    return c.html(page(`<p role="alert">That code is wrong or has expired.</p><a href="/device">Try again</a>`), 400);
  }

  const code = escapeHtml(userCode);

  return c.html(
    page(
      `<h2>Connect a device</h2><p><b>${escapeHtml(request.client.clientId)}</b> wants to sign in as ${escapeHtml(user.email)} with: ${escapeHtml(request.scopes.join(", ") || "no scopes")}.</p><p>Only approve if you started this on your own device.</p><form method="post" class="flex gap-2"><input type="hidden" name="user_code" value="${code}"><button name="answer" value="approve">Approve</button><button name="answer" value="deny">Deny</button></form>`,
    ),
  );
});

app.post("/device", async (c) => {
  const user = await currentUser(c);
  const form = await c.req.formData();
  const userCode = String(form.get("user_code") ?? "");

  if (!user) return c.redirect("/login?next=/device", 303);

  // The same limit as the page above: posting here directly must not be a way around it.
  const limit = await deviceLimit.consume(user.id);

  if (!limit.allowed) return tooMany(c, limit.retryAfter);

  const approved = form.get("answer") === "approve";
  const answered = approved
    ? await provider.approveDevice(userCode, { sub: user.id })
    : await provider.denyDevice(userCode);

  if (!answered) return c.html(page(`<p role="alert">That code is wrong or has expired.</p>`), 400);

  return c.html(page(`<p role="status">${approved ? "Approved: go back to your device." : "Denied."}</p>`));
});

// A relying party, as a separate app would be: signs in with a pushed authorization request (PAR).
const demo = new OAuth2Client({ issuer: ISSUER, clientId: "demo", clientSecret: "demo-secret" });
const redirectUri = `${ORIGIN}/demo/callback`;
const demoAuth = createSession<{ state: string; codeVerifier: string; nonce?: string }>({
  secrets,
  cookieName: "demo_auth",
  maxAge: 600,
});
const demoSession = createSession<{ idToken: string; claims: IdTokenClaims }>({
  secrets,
  cookieName: "demo",
  maxAge: 3600,
});

app.get("/demo", async (c) => {
  const { url, state, codeVerifier, nonce } = await demo.authorize({
    redirectUri,
    scopes: ["openid", "email"],
    par: true,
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

    c.header("set-cookie", await demoSession.commit({ idToken: tokens.idToken!, claims: tokens.idTokenClaims! }), {
      append: true,
    });

    return c.redirect("/", 302);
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

// Ends the demo app's session, then the provider's: RP-initiated logout with the id_token as the hint.
app.post("/demo/logout", async (c) => {
  const session = await demoSession.get(c.req.raw);

  c.header("set-cookie", demoSession.destroy());

  if (!session) return c.redirect("/", 303);

  const url = await demo.logoutUrl({ idTokenHint: session.idToken, postLogoutRedirectUri: `${ORIGIN}/` });

  return c.redirect(url, 303);
});

async function currentUser(c: Context) {
  const session = await idp.get(c.req.raw);

  return session ? userById(session.sub) : undefined;
}

async function signedIn(c: Context, user: User, next: string) {
  c.header("set-cookie", await idp.commit({ sub: user.id, authTime: Math.floor(Date.now() / 1000) }), {
    append: true,
  });

  return c.redirect(sameOrigin(next), 303);
}

/** Only this server's URLs, never one an attacker put in `next`. */
function sameOrigin(next: string) {
  const url = URL.parse(next, ORIGIN);

  return url?.origin === ORIGIN ? url.href : "/";
}

function tooMany(c: Context, retryAfter: number) {
  c.header("retry-after", String(retryAfter));

  return c.html(page(`<p role="alert">Too many attempts. Try again in ${retryAfter} seconds.</p>`), 429);
}

function hiddenNext(c: Context) {
  return `<input type="hidden" name="next" value="${escapeHtml(c.req.query("next") ?? "/")}">`;
}

function nextQuery(c: Context) {
  const next = c.req.query("next");

  return next ? `?next=${encodeURIComponent(next)}` : "";
}

function emailAndPassword(autocomplete: string) {
  return `<label>Email<input name="email" type="email" autocomplete="email" required></label><label>Password<input name="password" type="password" autocomplete="${autocomplete}" minlength="8" required></label>`;
}

function html(body: string) {
  return new Response(body, { headers: { "content-type": "text/html; charset=utf-8" } });
}

function page(body: string) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Identity provider + Hono</title>
  <!-- shortcut: Tailwind's in-browser build, fine for a demo; build the CSS with the Tailwind CLI in production. -->
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5"></script>
  <style type="text/tailwindcss">${styles}</style>
</head>
<body><main><h1><a href="/">Identity provider</a></h1>${body}</main></body>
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
  h1 a {
    @apply text-slate-900;
  }
  pre {
    @apply overflow-x-auto rounded-md bg-slate-50 p-3 text-xs ring-1 ring-slate-200;
  }
  code {
    @apply rounded bg-slate-100 px-1 text-sm;
  }
  [role="alert"] {
    @apply rounded-md bg-red-50 px-3 py-2 text-sm text-red-700;
  }
  [role="status"] {
    @apply rounded-md bg-green-50 px-3 py-2 text-sm text-green-700;
  }
}
`;

function escapeHtml(text: string) {
  return text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

serve({ fetch: app.fetch, port: 3000 }, () => console.log(ORIGIN));
