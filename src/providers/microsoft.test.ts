import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { MicrosoftClient } from "./microsoft.ts";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);
const contoso = "11111111-1111-1111-1111-111111111111";
const fabrikam = "22222222-2222-2222-2222-222222222222";

function idToken(tid: string, iss = `https://login.microsoftonline.com/${tid}/v2.0`): string {
  const data = `${encode({ alg: "RS256", kid: "k1" })}.${encode({ iss, tid, sub: "s", aud: "app", iat: now(), exp: now() + 60 })}`;

  return `${data}.${sign("sha256", Buffer.from(data), privateKey).toString("base64url")}`;
}

// Serves the signing keys at whichever tenant path the client asks for.
const fetch = async (input: RequestInfo | URL) =>
  String(input).endsWith("/discovery/v2.0/keys")
    ? Response.json({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1" }] })
    : new Response(null, { status: 404 });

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

test("a tenant ID admits only that tenant", async () => {
  const microsoft = new MicrosoftClient({ clientId: "app", tenant: contoso, fetch });

  await microsoft.verifyIdToken(idToken(contoso));
  await assert.rejects(microsoft.verifyIdToken(idToken(fabrikam)), /not an accepted issuer/);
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
