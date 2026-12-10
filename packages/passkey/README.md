# @tbdhdev/auth-passkey

Zero-dependency WebAuthn (passkey) relying-party verification for Node 24+ and edge runtimes. Built only on Web Crypto, with a minimal built-in CBOR decoder.

Opinions: user verification is required by default, attestation is opt-in (the options ask for `none`; `none` and `packed` are accepted, any other format is rejected, and trust in an attestation certificate is left to you), public keys are ES256, RS256 (2048-bit or larger) or EdDSA (Ed25519), and every verification failure is a `PasskeyError`.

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

Registration also checks the attestation format is `none` with an empty statement or a valid `packed` one (see [Attestation](#attestation)), that the credential id is 1 to 1023 bytes and matches `authData`, that nothing follows the public key unless the extensions flag is set, that CBOR maps have no duplicate keys, and that the public key imports.

Sign-in also checks the response is for the stored credential, the signature over `authData || SHA-256(clientDataJSON)` (ECDSA signatures arrive DER-encoded and are converted for Web Crypto), and that the sign count increased. Authenticators without a counter, like most synced passkeys, always send 0, which is accepted.

## Attestation

By default the options ask for `attestation: "none"`, and most passkeys (synced ones from Apple, Google or password managers) send `none` whatever you ask. To learn which authenticator model created a passkey, for example to allow only your company's security keys, ask for `"direct"`:

```ts
const options = registrationOptions({
  rpId: "example.com",
  rpName: "Example",
  user: { id: user.id, name: user.email },
  attestation: "direct",
});

// Later, after verifyRegistration:
passkey.attestation;
// undefined for a none attestation, or for packed:
// { fmt: "packed", aaguid: "cb69481e-8ff7-4039-93ec-0a2729a154a8", x5c: ["MIIC…", …] }
```

`verifyRegistration` accepts `none` and `packed` (WebAuthn §8.2) whatever the options asked for, and checks a `packed` statement:

- Self attestation (no `x5c`): `alg` is the credential public key's algorithm, and `sig` verifies over `authData || SHA-256(clientDataJSON)` with that key. It proves nothing about the model: `x5c` is empty.
- Full attestation: `sig` verifies with the public key of the first certificate in `x5c`, using `alg` (ES256, RS256 or EdDSA). That certificate must be X.509 version 3, not a CA (basic constraints), and its id-fido-gen-ce-aaguid extension, when present, must match the `aaguid` in `authData`.

Trust is not checked: not the certificate chain, a root, dates or revocation, nor the certificate's subject fields. A valid signature from a self-made certificate passes, so on its own `aaguid` proves nothing. To trust it, verify `x5c` (base64url DER, attestation certificate first) up to the attestation root that the [FIDO Metadata Service](https://fidoalliance.org/metadata/) lists for that `aaguid`, with an X.509 library, and reject self attestation if you need a known model.

## Not supported

- Attestation formats other than `none` and `packed` (`tpm`, `android-key`, `android-safetynet`, `apple`, `fido-u2f`…), and attestation trust: certificate chains, roots and the FIDO Metadata Service are left to you.
- Several allowed origins (e.g. Android apps) and `topOrigin`.
- Extensions, the backup flags (`BE`, `BS`) and `userHandle`: read them from the response yourself if you need them.
