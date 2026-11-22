// Runs the built library inside workerd (Cloudflare Workers' runtime) via Miniflare. Needs `pnpm build` first.
import assert from "node:assert/strict";
import { generateKeyPairSync, verify } from "node:crypto";
import { after, before, test } from "node:test";
import { createEmulator, type Emulator } from "emulate";
import { Miniflare } from "miniflare";
import { redirectUri, signInAs } from "./sign-in.ts";

const client = { clientId: "app.apps.googleusercontent.com", clientSecret: "GOCSPX-secret" };
let google: Emulator;
let worker: Miniflare;

before(async () => {
  google = await createEmulator({
    service: "google",
    port: 0,
    seed: {
      google: {
        users: [{ email: "mona@example.com", name: "Mona" }],
        oauth_clients: [
          { client_id: client.clientId, client_secret: client.clientSecret, redirect_uris: [redirectUri] },
        ],
      },
    },
  });
  worker = new Miniflare({
    modules: true,
    modulesRoot: new URL("..", import.meta.url).pathname,
    // The package is `"type": "module"`, which Miniflare doesn't read; bundlers like Wrangler do.
    modulesRules: [{ type: "ESModule", include: ["**/*.js"] }],
    scriptPath: new URL("edge-worker.js", import.meta.url).pathname,
    compatibilityDate: "2026-07-01",
  });
});

after(async () => {
  await worker?.dispose();
  await google?.close();
});

/** Calls the worker; it runs `action` with the library and returns JSON, or the error it hit. */
async function inWorker<T>(action: string, input: object): Promise<T> {
  const res = await worker.dispatchFetch("http://worker/", {
    method: "POST",
    body: JSON.stringify({ action, ...input }),
  });
  const data = (await res.json()) as T & { error?: string };

  if (data.error) assert.fail(`in workerd: ${data.error}`);

  return data;
}

test("Google sign-in runs inside workerd: PKCE, token exchange and RS256 id_token checks", async () => {
  const options = { client: { ...client, issuer: google.url }, redirectUri };
  const { url, state, codeVerifier, nonce } = await inWorker<{
    url: string;
    state: string;
    codeVerifier: string;
    nonce: string;
  }>("authorize", options);
  const callback = await signInAs(new URL(url), "mona@example.com");

  assert.equal(typeof callback, "string");

  const { claims } = await inWorker<{ claims: { email: string; nonce: string } }>("callback", {
    ...options,
    callback,
    checks: { redirectUri, state, codeVerifier, nonce },
  });

  assert.equal(claims.email, "mona@example.com");
  assert.equal(claims.nonce, nonce);
});

test("Apple's ES256 client secret is signed inside workerd", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { jwt } = await inWorker<{ jwt: string }>("appleSecret", {
    teamId: "TEAM001",
    keyId: "KEY001",
    clientId: "com.example.web",
    privateKey: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
  });
  const [header = "", payload = "", signature = ""] = jwt.split(".");
  const key = { key: publicKey, dsaEncoding: "ieee-p1363" } as const;

  assert.ok(verify("sha256", Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, "base64url")));
});
