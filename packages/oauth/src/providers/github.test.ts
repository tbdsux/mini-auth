import assert from "node:assert/strict";
import { test } from "node:test";
import { GitHubClient } from "./github.ts";

type Route = (init: RequestInit | undefined) => Response;

/** Stands in for github.com and api.github.com; records each request. */
function fakeGitHub(routes: Record<string, Route>) {
  const requests: { url: string; init: RequestInit | undefined }[] = [];
  const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);

    requests.push({ url, init });

    return routes[`${init?.method ?? "GET"} ${url}`]?.(init) ?? new Response(null, { status: 404 });
  };

  return { fetch, requests };
}

const redirectUri = "https://app.test/callback";
const user = { id: 1, login: "octocat", name: "Mona", avatar_url: "a", html_url: "h", email: "public@example.com" };

test("sign-in: default scopes, secret in body, comma-separated scopes split", async () => {
  const { fetch, requests } = fakeGitHub({
    "POST https://github.com/login/oauth/access_token": () =>
      Response.json({ access_token: "gho_1", token_type: "bearer", scope: "read:user,user:email" }),
  });
  const github = new GitHubClient({ clientId: "Iv1", clientSecret: "sec", fetch });
  const { url, state, codeVerifier, nonce } = await github.authorize({ redirectUri });

  assert.equal(url.origin + url.pathname, "https://github.com/login/oauth/authorize");
  assert.equal(url.searchParams.get("scope"), "read:user user:email");
  assert.equal(nonce, undefined, "no OIDC, so no nonce");

  const tokens = await github.callback(`${redirectUri}?code=c&state=${state}`, { redirectUri, state, codeVerifier });

  assert.deepEqual(tokens.scopes, ["read:user", "user:email"]);
  const body = new URLSearchParams(String(requests[0]?.init?.body));

  assert.equal(body.get("client_id"), "Iv1");
  assert.equal(body.get("client_secret"), "sec");
});

test("token errors sent with HTTP 200 become OAuth2Errors", async () => {
  const { fetch } = fakeGitHub({
    "POST https://github.com/login/oauth/access_token": () =>
      Response.json({ error: "bad_verification_code", error_description: "The code is incorrect or expired." }),
  });
  const github = new GitHubClient({ clientId: "Iv1", clientSecret: "sec", fetch });
  const checks = { redirectUri, state: "s", codeVerifier: "v" };

  await assert.rejects(github.callback(`${redirectUri}?code=c&state=s`, checks), { code: "bad_verification_code" });
});

test("getUser prefers the primary verified email", async () => {
  const { fetch, requests } = fakeGitHub({
    "GET https://api.github.com/user": () => Response.json(user),
    "GET https://api.github.com/user/emails": () =>
      Response.json([
        { email: "old@example.com", primary: false, verified: true },
        { email: "main@example.com", primary: true, verified: true },
      ]),
  });
  const github = new GitHubClient({ clientId: "Iv1", clientSecret: "sec", fetch });
  const me = await github.getUser("gho_1");

  assert.equal(me.login, "octocat");
  assert.equal(me.email, "main@example.com");
  assert.equal(me.emailVerified, true);
  assert.equal(new Headers(requests[0]?.init?.headers).get("authorization"), "Bearer gho_1");
});

test("getUser falls back to the public email without user:email, and maps 401", async () => {
  const { fetch } = fakeGitHub({
    "GET https://api.github.com/user": (init) =>
      new Headers(init?.headers).get("authorization") === "Bearer gho_1"
        ? Response.json(user)
        : Response.json({ message: "Bad credentials" }, { status: 401 }),
    "GET https://api.github.com/user/emails": () => Response.json({ message: "Not Found" }, { status: 404 }),
  });
  const github = new GitHubClient({ clientId: "Iv1", clientSecret: "sec", fetch });
  const me = await github.getUser("gho_1");

  assert.equal(me.email, "public@example.com");
  assert.equal(me.emailVerified, false);
  await assert.rejects(github.getUser("expired"), { code: "invalid_token", description: "Bad credentials" });
});

test("revoke calls GitHub's token API with Basic auth", async () => {
  const { fetch, requests } = fakeGitHub({
    "DELETE https://api.github.com/applications/Iv1/token": () => new Response(null, { status: 204 }),
  });
  const github = new GitHubClient({ clientId: "Iv1", clientSecret: "sec", fetch });

  await github.revoke("gho_1");
  const headers = new Headers(requests[0]?.init?.headers);

  assert.equal(headers.get("authorization"), `Basic ${btoa("Iv1:sec")}`);
  assert.equal(headers.get("content-type"), "application/json");
  assert.equal(headers.get("user-agent"), "@tbdhdev/auth-oauth", "GitHub rejects requests without one");
  assert.deepEqual(JSON.parse(String(requests[0]?.init?.body)), { access_token: "gho_1" });
});

test("trailing slashes on baseUrl and apiUrl are ignored", async () => {
  const { fetch, requests } = fakeGitHub({ "GET https://api.github.com/user": () => Response.json(user) });
  const github = new GitHubClient({
    clientId: "Iv1",
    clientSecret: "sec",
    baseUrl: "https://github.com/",
    apiUrl: "https://api.github.com/",
    fetch,
  });
  const { url } = await github.authorize({ redirectUri });

  assert.equal(url.origin + url.pathname, "https://github.com/login/oauth/authorize");
  await github.getUser("gho_1");
  assert.equal(requests[0]?.url, "https://api.github.com/user");
});
