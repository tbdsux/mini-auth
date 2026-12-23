# @tbdhdev/auth-passkey

Zero-dependency WebAuthn (passkey) relying-party verification for Node 24+ and edge runtimes. Built only on Web Crypto, with a minimal built-in CBOR decoder.

Opinions: user verification is required by default, attestation is opt-in (the options ask for `none`; `none` and `packed` are accepted, any other format is rejected, and trust in an attestation certificate is left to you), public keys are ES256, RS256 (2048-bit or larger) or EdDSA (Ed25519), and every verification failure is a `PasskeyError`.

The library stores nothing. It builds rows for [Better Auth](https://www.better-auth.com)'s `passkey` table (its passkey plugin's schema) that you insert with Drizzle, Prisma or plain SQL. The examples use Drizzle and a `passkey` table with Better Auth's columns: `id`, `name`, `publicKey`, `userId`, `credentialID`, `counter`, `deviceType`, `backedUp`, `transports`, `createdAt` and `aaguid`. Only the layout is Better Auth's: `publicKey` holds this library's base64url COSE key.

## Install

```sh
npm install @tbdhdev/auth-passkey
```

## Register a passkey

```ts
import { registrationOptions, verifyRegistration } from "@tbdhdev/auth-passkey";

// 1. Server: build options. Save options.challenge in the user's session.
const options = registrationOptions({
  rpId: "example.com",
  rpName: "Example",
  user: { id: user.id, name: user.email }, // id: at most 64 bytes, no personal data
  // The user's passkeys, so the same authenticator is not registered twice.
  excludeCredentials: await db.select().from(passkey).where(eq(passkey.userId, user.id)),
});

// 2. Browser: create the credential and send it back as JSON.
const credential = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
});
await fetch("/passkeys", { method: "POST", body: JSON.stringify(credential.toJSON()) });

// 3. Server: verify it, then insert the row with the user's id and a name for the passkey.
const { passkey: row } = await verifyRegistration(await request.json(), {
  challenge: session.challenge,
  origin: "https://example.com",
  rpId: "example.com",
});

await db.insert(passkey).values({ ...row, userId: user.id, name: "MacBook" });
```

`row` holds `id` (`crypto.randomUUID()`), `credentialID` and `publicKey` (base64url), `counter` (the sign count), `deviceType`, `backedUp`, `transports` (comma-separated, e.g. `"internal,hybrid"`), `aaguid` and `createdAt`. Add what only you know: `userId` and `name`.

Give `credentialID` a unique index, and refuse the registration when the insert hits it (WebAuthn §7.1). With a `none` attestation nothing proves who holds a credential, so without the index someone could register another user's `credentialID` under their own account.

- `deviceType` is `"multiDevice"` when the authenticator says the passkey can be synced or backed up (the `BE` flag), like those in iCloud Keychain, Google Password Manager or a password manager, and `"singleDevice"` when it is bound to one device, like most security keys.
- `backedUp` is whether it is backed up right now (the `BS` flag). A single-device passkey is never backed up; one that claims to be is rejected. Use these to suggest adding a second passkey when the only one is not backed up.
- `aaguid` is the authenticator model's UUID, all zeros when it does not say. Only a verified attestation makes it trustworthy (see [Attestation](#attestation)).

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

// 3. Server: look the passkey up by response.id, verify, then save the new counter.
const response = await request.json();
const [row] = await db
  .select()
  .from(passkey)
  .where(eq(passkey.credentialID, String(response.id)));

if (!row) return new Response("Unknown passkey", { status: 401 });

const counter = await verifyAuthentication(
  response,
  { challenge: session.challenge, origin: "https://example.com", rpId: "example.com" },
  row,
);

await db.update(passkey).set({ counter }).where(eq(passkey.id, row.id));
// row.userId is the user signing in.
```

To ask for a known user's passkeys only, pass their rows as `allowCredentials`, like `excludeCredentials` above.

Delete the challenge from the session after each attempt, so a response cannot be replayed.

## What is checked

Both: `clientDataJSON` `type`, `challenge` and `origin` (cross-origin iframes are rejected), the authenticator data's `rpIdHash` against SHA-256 of `rpId`, the user-present flag, and the user-verified flag unless `requireUserVerification: false`. Use that with `userVerification: "preferred"` or `"discouraged"` in the options.

Registration also checks the attestation format is `none` with an empty statement or a valid `packed` one (see [Attestation](#attestation)), that the credential id is 1 to 1023 bytes and matches `authData`, that nothing follows the public key unless the extensions flag is set, that CBOR maps have no duplicate keys, and that the public key imports.

Both also reject a response whose backup-state flag (`BS`) is set without the backup-eligible flag (`BE`).

Sign-in also checks the response is for the stored passkey, that nothing follows the authenticator data unless the extensions flag is set, the signature over `authData || SHA-256(clientDataJSON)` (ECDSA signatures arrive DER-encoded and are converted for Web Crypto), and that the sign count (`counter`) increased. Authenticators without a counter, like most synced passkeys, always send 0, which is accepted.

## Attestation

By default the options ask for `attestation: "none"`, and most passkeys (synced ones from Apple, Google or password managers) send `none` whatever you ask. To learn which authenticator model created a passkey, for example to allow only your company's security keys, ask for `"direct"`:

```ts
const options = registrationOptions({
  rpId: "example.com",
  rpName: "Example",
  user: { id: user.id, name: user.email },
  attestation: "direct",
});

// Later:
const { attestation } = await verifyRegistration(response, expected);
// attestation is undefined for a none attestation, or for packed:
// { fmt: "packed", aaguid: "cb69481e-8ff7-4039-93ec-0a2729a154a8", x5c: ["MIIC…", …] }
```

`verifyRegistration` accepts `none` and `packed` (WebAuthn §8.2) whatever the options asked for, and checks a `packed` statement:

- Self attestation (no `x5c`): `alg` is the credential public key's algorithm, and `sig` verifies over `authData || SHA-256(clientDataJSON)` with that key. It proves nothing about the model: `x5c` is empty.
- Full attestation: `sig` verifies with the public key of the first certificate in `x5c`, using `alg` (ES256, RS256 or EdDSA). That certificate must be X.509 version 3 with a basic constraints extension that says it is not a CA, and its id-fido-gen-ce-aaguid extension, when present, must match the `aaguid` in `authData`.

Trust is not checked: not the certificate chain, a root, dates or revocation, nor the certificate's subject fields. A valid signature from a self-made certificate passes, so on its own `aaguid` proves nothing. To trust it, verify `x5c` (base64url DER, attestation certificate first) up to the attestation root that the [FIDO Metadata Service](https://fidoalliance.org/metadata/) lists for that `aaguid`, with an X.509 library, and reject self attestation if you need a known model.

## Not supported

- Attestation formats other than `none` and `packed` (`tpm`, `android-key`, `android-safetynet`, `apple`, `fido-u2f`…), and attestation trust: certificate chains, roots and the FIDO Metadata Service are left to you.
- Several allowed origins (e.g. Android apps) and `topOrigin`.
- Extensions and `userHandle`: read them from the response yourself if you need them. The backup flags are read only at registration: `verifyAuthentication` does not update `backedUp`.
