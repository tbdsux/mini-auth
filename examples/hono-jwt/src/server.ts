import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { createRemoteJwks, JwtError, sign, verify } from "@tbdhdev/auth-jwt";

const ISSUER = "http://localhost:3000";

// shortcut: a new key pair per process invalidates every token on restart; load a stored private JWK in production.
const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
  "sign",
  "verify",
]);
const kid = crypto.randomUUID();
const publicJwk = { ...(await crypto.subtle.exportKey("jwk", publicKey)), kid, alg: "ES256", use: "sig" };
// Verify the way a separate API would: with the public keys fetched (and cached) from the issuer's JWKS endpoint.
const jwks = createRemoteJwks(`${ISSUER}/.well-known/jwks.json`);
const app = new Hono();

app.get("/.well-known/jwks.json", (c) => c.json({ keys: [publicJwk] }));

// shortcut: hands a token to anyone who asks; check a password or session here first.
app.post("/token", async (c) => {
  const { user } = await c.req.json<{ user?: unknown }>().catch(() => ({ user: undefined }));

  if (typeof user !== "string" || !user) return c.json({ error: 'send {"user": "<name>"}' }, 400);

  const token = await sign({ iss: ISSUER, sub: user, aud: "api", iat: Math.floor(Date.now() / 1000) }, privateKey, {
    alg: "ES256",
    kid,
    expiresIn: 15 * 60,
  });

  return c.json({ token });
});

app.get("/me", async (c) => {
  const token = c.req.header("authorization")?.match(/^Bearer (.+)$/)?.[1];

  if (!token) return c.json({ error: "missing bearer token" }, 401);

  try {
    const claims = await verify(token, { jwks, algorithms: ["ES256"], issuer: ISSUER, audience: "api" });

    return c.json({ user: claims.sub, claims });
  } catch (error) {
    if (error instanceof JwtError) return c.json({ error: error.message }, 401);

    throw error;
  }
});

serve({ fetch: app.fetch, port: 3000 }, () => console.log(ISSUER));
