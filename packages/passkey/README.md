# @tbdhdev/auth-passkey

Zero-dependency WebAuthn (passkey) relying-party verification for Node 24+ and edge runtimes. Built only on Web Crypto, with a minimal built-in CBOR decoder.

Opinions: user verification is required by default, attestation is not verified (the options ask for `none`, and any other format is rejected), public keys are ES256, RS256 (2048-bit or larger) or EdDSA (Ed25519), and every verification failure is a `PasskeyError`.

## Register a passkey

```ts
import { registrationOptions, verifyRegistration } from "@tbdhdev/auth-passkey";

// 1. Server: build options. Save options.challenge in the user's session.
const options = registrationOptions({
  rpId: "example.com",
  rpName: "Example",
  user: { id: user.id, name: user.email }, // id: at most 64 bytes, no personal data
  excludeCredentials: user.passkeys.map((p) => ({ id: p.credentialId, transports: p.transports })),
});

// 2. Browser: create the credential and send it back as JSON.
const credential = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
});
await fetch("/passkeys", { method: "POST", body: JSON.stringify(credential.toJSON()) });

// 3. Server: verify it, then store the result with the user.
const passkey = await verifyRegistration(await request.json(), {
  challenge: session.challenge,
  origin: "https://example.com",
  rpId: "example.com",
});
// { credentialId, publicKey, algorithm, signCount, transports }: all JSON-safe, publicKey is base64url COSE.
```

## Sign in

```ts
import { authenticationOptions, verifyAuthentication } from "@tbdhdev/auth-passkey";

// 1. Server: build options. Save options.challenge in the session.
// Leave allowCredentials out to let the browser offer any of the user's passkeys (usernameless sign-in).
const options = authenticationOptions({ rpId: "example.com" });

// 2. Browser
const credential = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
});
await fetch("/sign-in", { method: "POST", body: JSON.stringify(credential.toJSON()) });

// 3. Server: look the passkey up by response.id, verify, then save the new sign count.
const response = await request.json();
const passkey = await db.findPasskey(response.id); // its user is the one signing in
const signCount = await verifyAuthentication(
  response,
  { challenge: session.challenge, origin: "https://example.com", rpId: "example.com" },
  passkey,
);
await db.updateSignCount(passkey.credentialId, signCount);
```

Delete the challenge from the session after each attempt, so a response cannot be replayed.

## What is checked

Both: `clientDataJSON` `type`, `challenge` and `origin` (cross-origin iframes are rejected), the authenticator data's `rpIdHash` against SHA-256 of `rpId`, the user-present flag, and the user-verified flag unless `requireUserVerification: false`. Use that with `userVerification: "preferred"` or `"discouraged"` in the options.

Registration also checks the attestation format is `none` with an empty statement, that the credential id is 1 to 1023 bytes and matches `authData`, that nothing follows the public key unless the extensions flag is set, that CBOR maps have no duplicate keys, and that the public key imports.

Sign-in also checks the response is for the stored credential, the signature over `authData || SHA-256(clientDataJSON)` (ECDSA signatures arrive DER-encoded and are converted for Web Crypto), and that the sign count increased. Authenticators without a counter, like most synced passkeys, always send 0, which is accepted.

## Not supported

- Attestation formats other than `none` (`packed`, `tpm`, `android-key`, `apple`, `fido-u2f`…) and X.509 certificate chains: no authenticator model checks.
- Several allowed origins (e.g. Android apps) and `topOrigin`.
- Extensions, the backup flags (`BE`, `BS`) and `userHandle`: read them from the response yourself if you need them.
