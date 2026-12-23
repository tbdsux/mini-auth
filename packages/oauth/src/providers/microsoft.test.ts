import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { MicrosoftClient } from "./microsoft.ts";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);
const contoso = "c0a7c0a7-1111-4aaa-b111-11111111abcd";
const fabrikam = "22222222-2222-2222-2222-222222222222";

function idToken(tid: string, iss = `https://login.microsoftonline.com/${tid}/v2.0`): string {
  const data = `${encode({ alg: "RS256", kid: "k1" })}.${encode({ iss, tid, sub: "s", aud: "app", iat: now(), exp: now() + 60 })}`;

  return `${data}.${sign("sha256", Buffer.from(data), privateKey).toString("base64url")}`;
}

// Serves the signing keys at whichever tenant path the client asks for, and contoso's discovery document.
const fetch = async (input: RequestInfo | URL) => {
  const url = String(input);

  if (url.endsWith("/discovery/v2.0/keys")) {
    return Response.json({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1" }] });
  }

  if (url === "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0/.well-known/openid-configuration") {
    return Response.json({ issuer: `https://login.microsoftonline.com/${contoso}/v2.0` });
  }

  return new Response(null, { status: 404 });
};

test("common tenant accepts any tenant whose iss matches its own tid", async () => {
  const microsoft = new MicrosoftClient({ clientId: "app", fetch });

  assert.equal((await microsoft.verifyIdToken(idToken(contoso))).tid, contoso);
  assert.equal((await microsoft.verifyIdToken(idToken(fabrikam))).tid, fabrikam);
  await assert.rejects(
    microsoft.verifyIdToken(idToken(contoso, `https://login.microsoftonline.com/${fabrikam}/v2.0`)),
    /not an accepted issuer/,
  );
  await assert.rejects(microsoft.verifyIdToken(idToken(contoso, "https://evil.test/v2.0")), /not an accepted issuer/);
});

test("a tenant ID admits only that tenant, in any letter case", async () => {
  for (const tenant of [contoso, contoso.toUpperCase()]) {
    const microsoft = new MicrosoftClient({ clientId: "app", tenant, fetch });

    await microsoft.verifyIdToken(idToken(contoso));
    await assert.rejects(microsoft.verifyIdToken(idToken(fabrikam)), /not an accepted issuer/);
  }
});

test("a tenant domain name admits only the tenant it resolves to", async () => {
  const microsoft = new MicrosoftClient({ clientId: "app", tenant: "contoso.onmicrosoft.com", fetch });

  assert.equal((await microsoft.verifyIdToken(idToken(contoso))).tid, contoso);
  await assert.rejects(microsoft.verifyIdToken(idToken(fabrikam)), /not from the contoso\.onmicrosoft\.com tenant/);

  const unknown = new MicrosoftClient({ clientId: "app", tenant: "nobody.example", fetch });

  await assert.rejects(unknown.verifyIdToken(idToken(contoso)), { code: "invalid_response" });
});

test("logoutUrl and deviceAuthorization use the tenant's endpoints", async () => {
  const urls: string[] = [];
  const client = new MicrosoftClient({
    clientId: "app",
    tenant: contoso,
    fetch: async (input) => {
      urls.push(String(input));

      return Response.json({ device_code: "d", user_code: "u", verification_uri: "https://x", expires_in: 900 });
    },
  });
  const logout = await client.logoutUrl({ postLogoutRedirectUri: "https://app.example/" });

  assert.equal(
    String(logout),
    `https://login.microsoftonline.com/${contoso}/oauth2/v2.0/logout?client_id=app&post_logout_redirect_uri=https%3A%2F%2Fapp.example%2F`,
  );

  assert.equal((await client.deviceAuthorization()).userCode, "u");
  assert.deepEqual(urls, [`https://login.microsoftonline.com/${contoso}/oauth2/v2.0/devicecode`]);
});

test("consumers and organizations admit only their kind of account", async () => {
  const personal = "9188040d-6c67-4c5b-b112-36a304b66dad";
  const consumers = new MicrosoftClient({ clientId: "app", tenant: "consumers", fetch });
  const organizations = new MicrosoftClient({ clientId: "app", tenant: "organizations", fetch });

  await consumers.verifyIdToken(idToken(personal));
  await assert.rejects(consumers.verifyIdToken(idToken(contoso)), /not an accepted issuer/);
  await organizations.verifyIdToken(idToken(contoso));
  await assert.rejects(organizations.verifyIdToken(idToken(personal)), /not an accepted issuer/);
});

test("tid is compared in any letter case", async () => {
  const personal = "9188040D-6C67-4C5B-B112-36A304B66DAD";
  const organizations = new MicrosoftClient({ clientId: "app", tenant: "organizations", fetch });

  await assert.rejects(organizations.verifyIdToken(idToken(personal)), /not an accepted issuer/);

  for (const [tenant, tid] of [
    ["consumers", personal],
    [contoso, contoso.toUpperCase()],
    ["contoso.onmicrosoft.com", contoso.toUpperCase()],
  ] as const) {
    await new MicrosoftClient({ clientId: "app", tenant, fetch }).verifyIdToken(idToken(tid));
  }
});
