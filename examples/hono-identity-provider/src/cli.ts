// A command-line app that signs in with the device flow, like `gh auth login`. Start the server first.
import { createAuthFetch, createDPoP, OAuth2Client } from "@tbdhdev/auth-oauth";

const ISSUER = "http://localhost:3000/oidc";

// Not extractable: the private key never leaves this process, so its DPoP-bound tokens are useless anywhere else.
const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
const cli = new OAuth2Client({ issuer: ISSUER, clientId: "cli", dpop: createDPoP(keyPair) });
const device = await cli.deviceAuthorization({ scopes: ["openid", "email"] });

console.log(`Open ${device.verificationUri} and enter the code ${device.userCode}`);
console.log(`(or open ${device.verificationUriComplete})`);
console.log("Waiting for you to approve...");

const tokens = await cli.pollDeviceToken(device);

console.log(`Signed in as ${tokens.idTokenClaims?.email} with a ${tokens.tokenType} token.`);

// Sends the token with a fresh DPoP proof per request, and refreshes it when it expires.
const api = createAuthFetch({
  client: cli,
  origins: [ISSUER],
  getStoredToken: () => tokens,
  getNewToken: () => Promise.reject(new Error("Signed out: run the CLI again")),
});
const res = await api(`${ISSUER}/userinfo`);

console.log("/userinfo:", await res.json());
