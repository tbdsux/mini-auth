// End-to-end sign-in against local provider emulators (https://emulate.dev). No network needed.
import assert from "node:assert/strict";
import { generateKeyPairSync, verify } from "node:crypto";
import { after, before, describe, test } from "node:test";
import { createEmulator, type Emulator } from "emulate";
import { AppleClient, appleClientSecret } from "./apple.ts";
import { ClerkClient } from "./clerk.ts";
import { CognitoClient } from "./cognito.ts";
import { GitHubClient } from "./github.ts";
import { GoogleClient } from "./google.ts";
import { LinearClient } from "./linear.ts";
import { MicrosoftClient } from "./microsoft.ts";
import { OktaClient } from "./okta.ts";
import { SlackClient } from "./slack.ts";
import { VercelClient } from "./vercel.ts";
import { redirectUri, signInAs } from "../../test/sign-in.ts";

describe("Google emulator", () => {
  let emulator: Emulator;
  const client = { clientId: "app.apps.googleusercontent.com", clientSecret: "GOCSPX-secret" };

  before(async () => {
    emulator = await createEmulator({
      service: "google",
      port: 0,
      seed: {
        google: {
          users: [
            { email: "mona@example.com", name: "Mona" },
            { email: "admin@acme.com", name: "Admin", hd: "acme.com" },
          ],
          oauth_clients: [
            { client_id: client.clientId, client_secret: client.clientSecret, redirect_uris: [redirectUri] },
          ],
        },
      },
    });
  });
  after(() => emulator.close());

  test("signs in and verifies the id_token, then refreshes and revokes", async () => {
    const google = new GoogleClient({ ...client, issuer: emulator.url });
    const { url, state, codeVerifier, nonce } = await google.authorize({ redirectUri, offline: true });
    const callback = await signInAs(url, "mona@example.com");

    const tokens = await google.callback(callback, { redirectUri, state, codeVerifier, nonce });

    assert.equal(tokens.idTokenClaims?.email, "mona@example.com");
    assert.equal(tokens.idTokenClaims?.nonce, nonce);
    assert.ok(tokens.refreshToken, "offline access returns a refresh token");

    const refreshed = await google.refresh(tokens);

    assert.notEqual(refreshed.accessToken, tokens.accessToken);
    assert.equal(refreshed.idTokenClaims?.sub, tokens.idTokenClaims?.sub);

    await google.revoke(refreshed.refreshToken!, "refresh_token");
    await assert.rejects(google.refresh(refreshed), { code: "invalid_grant" });
  });

  test("hostedDomain admits only that Workspace domain", async () => {
    const google = new GoogleClient({ ...client, issuer: emulator.url, hostedDomain: "acme.com" });

    const ok = await google.authorize({ redirectUri });

    assert.equal(ok.url.searchParams.get("hd"), "acme.com");
    const tokens = await google.callback(await signInAs(ok.url, "admin@acme.com"), { redirectUri, ...ok });

    assert.equal(tokens.idTokenClaims?.hd, "acme.com");

    const other = await google.authorize({ redirectUri });

    await assert.rejects(
      google.callback(await signInAs(other.url, "mona@example.com"), { redirectUri, ...other }),
      /acme\.com domain/,
    );
  });
});

describe("GitHub emulator", () => {
  let emulator: Emulator;
  const client = { clientId: "Iv1.app", clientSecret: "secret" };

  before(async () => {
    emulator = await createEmulator({
      service: "github",
      port: 0,
      seed: {
        github: {
          users: [{ login: "octocat", name: "The Octocat", email: "octocat@example.com" }],
          oauth_apps: [
            {
              client_id: client.clientId,
              client_secret: client.clientSecret,
              name: "App",
              redirect_uris: [redirectUri],
            },
          ],
        },
      },
    });
  });
  after(() => emulator.close());

  test("signs in, reads the user, and revokes the token", async () => {
    const github = new GitHubClient({ ...client, baseUrl: emulator.url, apiUrl: emulator.url });
    const { url, state, codeVerifier } = await github.authorize({ redirectUri });
    const tokens = await github.callback(await signInAs(url, "octocat"), { redirectUri, state, codeVerifier });

    const user = await github.getUser(tokens.accessToken);

    assert.equal(user.login, "octocat");
    assert.equal(user.email, "octocat@example.com");

    await github.revoke(tokens.accessToken);
    await assert.rejects(github.getUser(tokens.accessToken), { code: "invalid_token" });
  });

  test("a wrong client secret surfaces GitHub's error code", async () => {
    const github = new GitHubClient({ ...client, clientSecret: "wrong", baseUrl: emulator.url, apiUrl: emulator.url });
    const { url, state, codeVerifier } = await github.authorize({ redirectUri });
    const callback = await signInAs(url, "octocat");

    await assert.rejects(github.callback(callback, { redirectUri, state, codeVerifier }), {
      code: "incorrect_client_credentials",
    });
  });
});

/** Starts one emulator for a `describe` block and returns a getter for it. */
function useEmulator(service: string, seed: Record<string, unknown>): () => Emulator {
  let emulator: Emulator | undefined;

  before(async () => {
    emulator = await createEmulator({ service: service as "google", port: 0, seed: { [service]: seed } });
  });
  after(() => emulator?.close());

  return () => emulator ?? assert.fail("emulator not started");
}

describe("Microsoft emulator", () => {
  const client = { clientId: "ms-app", clientSecret: "ms-secret" };
  const emulator = useEmulator("microsoft", {
    users: [{ email: "mona@contoso.com", name: "Mona" }],
    oauth_clients: [
      { client_id: client.clientId, client_secret: client.clientSecret, name: "App", redirect_uris: [redirectUri] },
    ],
  });

  test("signs in with offline access and rotates the refresh token", async () => {
    // The emulator serves the personal-accounts tenant.
    const issuer = `${emulator().url}/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0`;
    const microsoft = new MicrosoftClient({ ...client, issuer });
    const { url, state, codeVerifier, nonce } = await microsoft.authorize({ redirectUri, offline: true });

    assert.match(url.searchParams.get("scope") ?? "", /offline_access/);
    const tokens = await microsoft.callback(await signInAs(url, "mona@contoso.com"), {
      redirectUri,
      state,
      codeVerifier,
      nonce,
    });

    assert.equal(tokens.idTokenClaims?.email, "mona@contoso.com");

    const refreshed = await microsoft.refresh(tokens);

    assert.notEqual(refreshed.refreshToken, tokens.refreshToken, "Microsoft rotates refresh tokens");
    assert.equal(refreshed.idTokenClaims?.sub, tokens.idTokenClaims?.sub);
  });
});

describe("Okta emulator", () => {
  const client = { clientId: "okta-app", clientSecret: "okta-secret" };
  const emulator = useEmulator("okta", {
    users: [{ login: "mona@okta.local", email: "mona@okta.local", first_name: "Mona", last_name: "Lisa" }],
    authorization_servers: [{ id: "default", name: "default", audiences: ["api://default"] }],
    oauth_clients: [
      {
        client_id: client.clientId,
        client_secret: client.clientSecret,
        name: "App",
        redirect_uris: [redirectUri],
        auth_server_id: "default",
      },
    ],
  });

  test("signs in through a custom authorization server, refreshes and revokes", async () => {
    const okta = new OktaClient({ ...client, issuer: `${emulator().url}/oauth2/default` });
    const { url, state, codeVerifier, nonce } = await okta.authorize({ redirectUri, offline: true });
    const tokens = await okta.callback(await signInAs(url, "mona@okta.local"), {
      redirectUri,
      state,
      codeVerifier,
      nonce,
    });

    assert.equal(tokens.idTokenClaims?.email, "mona@okta.local");

    const refreshed = await okta.refresh(tokens);

    await okta.revoke(refreshed.refreshToken!, "refresh_token");
    await assert.rejects(okta.refresh(refreshed), { code: "invalid_grant" });
  });
});

describe("Clerk emulator", () => {
  const client = { clientId: "clerk-app", clientSecret: "clerk-secret" };
  const emulator = useEmulator("clerk", {
    users: [
      { first_name: "Mona", last_name: "Lisa", email_addresses: ["mona@example.com"], password: "clerk_test_password" },
    ],
    oauth_applications: [
      { client_id: client.clientId, client_secret: client.clientSecret, name: "App", redirect_uris: [redirectUri] },
    ],
  });

  test("signs in and verifies the id_token", async () => {
    const clerk = new ClerkClient({ ...client, issuer: emulator().url });
    // emulate 0.14 drops the nonce from Clerk id_tokens (real Clerk returns it), and a missing nonce is rejected.
    const withNonce = await clerk.authorize({ redirectUri });

    await assert.rejects(
      clerk.callback(await signInAs(withNonce.url, "mona@example.com"), { redirectUri, ...withNonce }),
      /nonce does not match/,
    );

    const { url, state, codeVerifier } = await clerk.authorize({ redirectUri, nonce: false });
    const tokens = await clerk.callback(await signInAs(url, "mona@example.com"), { redirectUri, state, codeVerifier });

    assert.equal(tokens.idTokenClaims?.email, "mona@example.com");
  });
});

describe("Cognito emulator", () => {
  const emulator = useEmulator("aws", {
    cognito: {
      user_pools: [
        {
          id: "us-east-1_emulate",
          users: [{ username: "mona", password: "LocalPass123!", attributes: { email: "mona@example.com" } }],
        },
      ],
    },
  });

  test("signs in with the default public client", async () => {
    // The emulator's default pool has a public app client that allows this redirect URI.
    const cognito = new CognitoClient({
      clientId: "emulateclient",
      issuer: `${emulator().url}/cognito-idp/us-east-1_emulate`,
    });
    const { url, state, codeVerifier, nonce } = await cognito.authorize({ redirectUri });
    const tokens = await cognito.callback(await signInAs(url, "mona"), { redirectUri, state, codeVerifier, nonce });

    assert.equal(tokens.idTokenClaims?.["cognito:username"], "mona");
    assert.equal(tokens.idTokenClaims?.token_use, "id");
  });
});

describe("Apple emulator", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const keys = { teamId: "TEAM001", keyId: "KEY001", privateKey: pem };
  const emulator = useEmulator("apple", {
    users: [{ email: "mona@icloud.com", name: "Mona Lisa" }],
    oauth_clients: [{ client_id: "com.example.web", team_id: keys.teamId, name: "App", redirect_uris: [redirectUri] }],
  });

  test("signs in through form_post and reads the one-time user field", async () => {
    const apple = new AppleClient({ clientId: "com.example.web", ...keys, issuer: emulator().url });
    const { url, state, codeVerifier, nonce } = await apple.authorize({ redirectUri });

    assert.equal(url.searchParams.get("response_mode"), "form_post");
    assert.equal(url.searchParams.get("scope"), "name email");

    const body = await signInAs(url, "mona@icloud.com");

    assert.ok(body instanceof URLSearchParams, "Apple posts the callback");
    const tokens = await apple.callback(body, { redirectUri, state, codeVerifier, nonce });

    assert.equal(tokens.idTokenClaims?.email, "mona@icloud.com");
    assert.equal(tokens.idTokenClaims?.nonce, nonce);

    if (body.has("user")) assert.ok(tokens.user, "parses the user field when Apple sends it");
  });

  test("the client secret is an ES256 JWT Apple can verify, reused until it nears expiry", async () => {
    const mint = appleClientSecret({ ...keys, clientId: "com.example.web" });
    const jwt = await mint();
    const [header = "", payload = "", signature = ""] = jwt.split(".");
    const valid = verify(
      "sha256",
      Buffer.from(`${header}.${payload}`),
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(signature, "base64url"),
    );

    assert.ok(valid, "signature verifies with the key's public half");
    assert.deepEqual(JSON.parse(Buffer.from(header, "base64url").toString()), { alg: "ES256", kid: "KEY001" });
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString());

    assert.equal(claims.iss, "TEAM001");
    assert.equal(claims.sub, "com.example.web");
    assert.equal(claims.aud, "https://appleid.apple.com");
    assert.equal(await mint(), jwt, "cached");
  });
});

describe("Slack emulator", () => {
  const client = { clientId: "1234.5678", clientSecret: "slack-secret" };
  const emulator = useEmulator("slack", {
    users: [{ name: "mona", real_name: "Mona Lisa", email: "mona@example.com" }],
    oauth_apps: [
      { client_id: client.clientId, client_secret: client.clientSecret, name: "App", redirect_uris: [redirectUri] },
    ],
  });

  test("installs the app with bot and user scopes, then revokes the bot token", async () => {
    const slack = new SlackClient({ ...client, baseUrl: emulator().url });
    const { url, state, codeVerifier } = await slack.authorize({
      redirectUri,
      scopes: ["chat:write", "channels:read"],
      userScopes: ["users:read"],
    });

    assert.equal(url.searchParams.get("scope"), "chat:write,channels:read");
    assert.equal(url.searchParams.get("user_scope"), "users:read");

    const tokens = await slack.callback(await signInAs(url, "mona"), { redirectUri, state, codeVerifier });

    assert.ok(tokens.accessToken.startsWith("xoxb-"), "bot token");
    assert.ok(tokens.team?.id);
    assert.ok(tokens.authedUser?.accessToken, "user token for userScopes");
    assert.deepEqual(tokens.scopes, ["chat:write", "channels:read"]);

    await slack.revoke(tokens.accessToken);
    await assert.rejects(slack.revoke(tokens.accessToken));
  });
});

describe("Linear emulator", () => {
  const client = { clientId: "lin_app", clientSecret: "lin_secret" };
  const emulator = useEmulator("linear", {
    users: [{ email: "mona@example.com", name: "Mona Lisa" }],
    oauth_apps: [
      {
        client_id: client.clientId,
        client_secret: client.clientSecret,
        name: "App",
        redirect_uris: [redirectUri],
        scopes: ["read", "write"],
        actor: "user",
      },
    ],
  });

  test("signs in, reads the viewer, and revokes the token", async () => {
    const linear = new LinearClient({ ...client, baseUrl: emulator().url, apiUrl: emulator().url });
    const { url, state, codeVerifier } = await linear.authorize({ redirectUri, scopes: ["read", "write"] });

    assert.equal(url.searchParams.get("scope"), "read,write");
    const tokens = await linear.callback(await signInAs(url, "mona@example.com"), { redirectUri, state, codeVerifier });

    const viewer = await linear.getViewer(tokens.accessToken);

    assert.equal(viewer.email, "mona@example.com");
    await linear.revoke(tokens.accessToken, "access_token");
    await assert.rejects(linear.getViewer(tokens.accessToken));
  });
});

describe("Vercel emulator", () => {
  const client = { clientId: "oac_app", clientSecret: "vercel-secret" };
  const emulator = useEmulator("vercel", {
    users: [{ username: "mona", name: "Mona Lisa", email: "mona@example.com" }],
    integrations: [
      { client_id: client.clientId, client_secret: client.clientSecret, name: "App", redirect_uris: [redirectUri] },
    ],
  });

  test("signs in and reads the user", async () => {
    const vercel = new VercelClient({ ...client, baseUrl: emulator().url, apiUrl: emulator().url });
    // The emulator issues no id_token, so skip `openid` (which would require one).
    const { url, state, codeVerifier } = await vercel.authorize({ redirectUri, scopes: ["email", "profile"] });
    const tokens = await vercel.callback(await signInAs(url, "mona"), { redirectUri, state, codeVerifier });
    const user = await vercel.getUser(tokens.accessToken);

    assert.equal(user.email, "mona@example.com");
  });
});
