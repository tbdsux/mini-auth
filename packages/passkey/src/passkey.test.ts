import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { describe, test } from "node:test";
import { decodeCbor } from "./cbor.ts";
import {
  authenticationOptions,
  type AuthenticationResponse,
  type Passkey,
  registrationOptions,
  type RegistrationResponse,
  verifyAuthentication,
  verifyRegistration,
} from "./index.ts";

const rpId = "example.com";
const origin = "https://example.com";
const b64 = (bytes: Uint8Array | string) => Buffer.from(bytes).toString("base64url");
const bytes = (s: string | undefined) => Buffer.from(s!, "base64url");
const sha256 = async (data: Uint8Array<ArrayBuffer>) => Buffer.from(await crypto.subtle.digest("SHA-256", data));
const aaguid = Buffer.from("00112233445566778899aabbccddeeff", "hex");

/** Test-only CBOR encoder: integers, byte and text strings, arrays, maps and plain objects. */
function cbor(value: unknown): Buffer {
  const out: number[] = [];

  const head = (major: number, n: number) => {
    if (n < 24) out.push((major << 5) | n);
    else if (n < 0x100) out.push((major << 5) | 24, n);
    else if (n < 0x10000) out.push((major << 5) | 25, n >> 8, n & 0xff);
    else out.push((major << 5) | 26, n >>> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
  };

  const write = (v: unknown) => {
    if (typeof v === "number") head(v < 0 ? 1 : 0, v < 0 ? -1 - v : v);
    else if (v instanceof Uint8Array) {
      head(2, v.length);
      out.push(...v);
    } else if (typeof v === "string") {
      const utf8 = Buffer.from(v);

      head(3, utf8.length);
      out.push(...utf8);
    } else if (Array.isArray(v)) {
      head(4, v.length);
      v.forEach(write);
    } else {
      const entries = v instanceof Map ? [...v] : Object.entries(v as object);

      head(5, entries.length);

      for (const [key, item] of entries) {
        write(key);
        write(item);
      }
    }
  };

  write(value);

  return Buffer.from(out);
}

function derInt(n: Uint8Array): number[] {
  let i = 0;

  while (i < n.length - 1 && n[i] === 0) i++;

  const trimmed = [...n.subarray(i)];

  return trimmed[0]! & 0x80 ? [0x02, trimmed.length + 1, 0, ...trimmed] : [0x02, trimmed.length, ...trimmed];
}

/** WebCrypto gives raw r||s; authenticators send DER. */
function toDer(raw: Uint8Array): Buffer {
  const body = [...derInt(raw.subarray(0, 32)), ...derInt(raw.subarray(32))];

  return Buffer.from([0x30, body.length, ...body]);
}

/** Signs like an authenticator: ECDSA signatures come out DER-encoded. */
async function sign(key: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<Buffer> {
  const ecdsa = key.algorithm.name === "ECDSA";
  const params = ecdsa ? { name: "ECDSA", hash: "SHA-256" } : key.algorithm;
  const signature = new Uint8Array(await crypto.subtle.sign(params, key, data));

  return ecdsa ? toDer(signature) : Buffer.from(signature);
}

/** Test-only DER element: tag, length, contents. */
function tlv(tag: number, ...parts: Uint8Array[]): Buffer<ArrayBuffer> {
  const body = Buffer.concat(parts);
  const n = body.length;
  const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];

  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

const hexTlv = (tag: number, hex: string) => tlv(tag, Buffer.from(hex, "hex"));

/**
 * A self-signed packed attestation certificate (WebAuthn §8.2.1), built by hand: Node can read X.509 but not write it.
 * `aaguid: null` leaves the id-fido-gen-ce-aaguid extension out, `ca: null` basicConstraints.
 */
async function attestationCertificate(
  keys: CryptoKeyPair,
  o: { ca?: boolean | null; aaguid?: Uint8Array | null; v1?: boolean } = {},
): Promise<Buffer<ArrayBuffer>> {
  const ecdsaWithSha256 = tlv(0x30, hexTlv(0x06, "2a8648ce3d040302"));
  const rdn = (oid: string, value: string) => tlv(0x31, tlv(0x30, hexTlv(0x06, oid), tlv(0x0c, Buffer.from(value))));
  // OU (2.5.4.11) and CN (2.5.4.3).
  const name = tlv(0x30, rdn("55040b", "Authenticator Attestation"), rdn("550403", "Test Authenticator"));
  const certAaguid = o.aaguid === undefined ? aaguid : o.aaguid;
  const extensions = [
    // Critical basicConstraints; DER leaves cA out when false.
    ...(o.ca === null
      ? []
      : [
          tlv(
            0x30,
            hexTlv(0x06, "551d13"),
            hexTlv(0x01, "ff"),
            tlv(0x04, tlv(0x30, ...(o.ca ? [hexTlv(0x01, "ff")] : []))),
          ),
        ]),
    ...(certAaguid ? [tlv(0x30, hexTlv(0x06, "2b0601040182e51c010104"), tlv(0x04, tlv(0x04, certAaguid)))] : []),
  ];
  const tbs = tlv(
    0x30,
    ...(o.v1 ? [] : [tlv(0xa0, hexTlv(0x02, "02"))]),
    hexTlv(0x02, "01"),
    ecdsaWithSha256,
    name,
    tlv(0x30, tlv(0x17, Buffer.from("250101000000Z")), tlv(0x17, Buffer.from("350101000000Z"))),
    name,
    Buffer.from(await crypto.subtle.exportKey("spki", keys.publicKey)),
    ...(o.v1 ? [] : [tlv(0xa3, tlv(0x30, ...extensions))]),
  );

  return tlv(0x30, tbs, ecdsaWithSha256, tlv(0x03, Buffer.from([0]), await sign(keys.privateKey, tbs)));
}

type Alg = -7 | -257 | -8;

interface Overrides {
  origin?: string;
  rpId?: string;
  type?: string;
  flags?: number;
  counter?: number;
  fmt?: string;
  /** Credential id written into authData instead of the device's. */
  rawId?: Uint8Array;
  /** Bytes appended after the COSE public key, or after get()'s authData. */
  trailing?: number[];
  /** Sends a packed attestation signed by the credential key (self attestation), or by `key` with `x5c`. */
  packed?: { alg?: number; key?: CryptoKey; x5c?: Uint8Array[] };
}

const clientData = (type: string, challenge: string, o: Overrides) =>
  Buffer.from(JSON.stringify({ type: o.type ?? type, challenge, origin: o.origin ?? origin, crossOrigin: false }));

const authData = async (o: Overrides, flags: number, count: number, attested: Uint8Array = new Uint8Array()) => {
  const signCount = Buffer.alloc(4);

  signCount.writeUInt32BE(count);

  return Buffer.concat([
    await sha256(Buffer.from(o.rpId ?? rpId)),
    Buffer.from([o.flags ?? flags]),
    signCount,
    attested,
  ]);
};

/** A fake authenticator: a WebCrypto key pair that answers create() and get() like a browser would. */
async function authenticator(alg: Alg) {
  const generate = {
    [-7]: { name: "ECDSA", namedCurve: "P-256" },
    [-257]: {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    [-8]: { name: "Ed25519" },
  }[alg];
  const { publicKey, privateKey } = (await crypto.subtle.generateKey(generate, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", publicKey);
  const cose = (
    alg === -7
      ? [
          [1, 2],
          [3, -7],
          [-1, 1],
          [-2, bytes(jwk.x)],
          [-3, bytes(jwk.y)],
        ]
      : alg === -257
        ? [
            [1, 3],
            [3, -257],
            [-1, bytes(jwk.n)],
            [-2, bytes(jwk.e)],
          ]
        : [
            [1, 1],
            [3, -8],
            [-1, 6],
            [-2, bytes(jwk.x)],
          ]
  ) as [number, unknown][];
  const rawId = crypto.getRandomValues(new Uint8Array(16));
  const id = b64(rawId);
  let counter = 0;

  return {
    id,

    async create(challenge: string, o: Overrides = {}): Promise<RegistrationResponse> {
      const credentialId = o.rawId ?? rawId;
      const length = Buffer.from([credentialId.length >> 8, credentialId.length & 0xff]);
      const attested = Buffer.concat([
        aaguid,
        length,
        credentialId,
        cbor(new Map(cose)),
        Buffer.from(o.trailing ?? []),
      ]);
      const json = clientData("webauthn.create", challenge, o);
      const data = await authData(o, 0x45, 0, attested);
      const { packed } = o;
      const attStmt = packed && {
        alg: packed.alg ?? alg,
        sig: await sign(packed.key ?? privateKey, Buffer.concat([data, await sha256(json)])),
        ...(packed.x5c && { x5c: packed.x5c }),
      };
      const attestationObject = cbor({
        fmt: o.fmt ?? (packed ? "packed" : "none"),
        attStmt: attStmt ?? {},
        authData: data,
      });

      return {
        id,
        type: "public-key",
        response: {
          clientDataJSON: b64(json),
          attestationObject: b64(attestationObject),
          transports: ["internal", "hybrid"],
        },
      };
    },

    async get(challenge: string, o: Overrides = {}): Promise<AuthenticationResponse> {
      const json = clientData("webauthn.get", challenge, o);
      const data = await authData(o, 0x05, o.counter ?? ++counter, Buffer.from(o.trailing ?? []));
      const signature = await sign(privateKey, Buffer.concat([data, await sha256(json)]));

      return {
        id,
        type: "public-key",
        response: {
          clientDataJSON: b64(json),
          authenticatorData: b64(data),
          signature: b64(signature),
          userHandle: null,
        },
      };
    },
  };
}

async function registered(alg: Alg) {
  const device = await authenticator(alg);
  const { challenge } = registrationOptions({ rpId, rpName: "Example", user: { id: "user-1", name: "ada" } });
  const { passkey } = await verifyRegistration(await device.create(challenge), { challenge, origin, rpId });

  return { device, passkey };
}

for (const [name, alg] of [
  ["ES256", -7],
  ["RS256", -257],
  ["EdDSA", -8],
] as const) {
  test(`${name}: register, then sign in twice`, async () => {
    const { device, passkey } = await registered(alg);

    assert.match(passkey.id, /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[\da-f]{4}-[\da-f]{12}$/);
    assert.ok(Date.now() - passkey.createdAt.getTime() < 1000);
    assert.deepEqual({ ...passkey, id: typeof passkey.id, publicKey: typeof passkey.publicKey, createdAt: "Date" }, {
      id: "string",
      credentialID: device.id,
      publicKey: "string",
      counter: 0,
      deviceType: "singleDevice",
      backedUp: false,
      transports: "internal,hybrid",
      aaguid: "00112233-4455-6677-8899-aabbccddeeff",
      createdAt: "Date",
    } satisfies Record<Exclude<keyof Passkey, "userId" | "name">, unknown>);

    // Persist and reload, as a database would.
    const stored: Passkey = JSON.parse(JSON.stringify({ ...passkey, userId: "user-1" }));

    for (const expectedCount of [1, 2]) {
      const { challenge } = authenticationOptions({ rpId, allowCredentials: [stored] });
      const response = await device.get(challenge);

      stored.counter = await verifyAuthentication(response, { challenge, origin, rpId }, stored);

      assert.equal(stored.counter, expectedCount);
    }
  });
}

test("options carry a random challenge and the WebAuthn JSON shape", () => {
  const creation = registrationOptions({
    rpId,
    rpName: "Example",
    user: { id: "user-1", name: "ada" },
    excludeCredentials: [
      { credentialID: "abc", transports: "usb,,nfc" },
      { credentialID: "def", transports: null },
      { credentialID: "ghi" },
    ],
  });
  const request = authenticationOptions({ rpId });

  assert.match(creation.challenge, /^[\w-]{43}$/);
  assert.notEqual(creation.challenge, request.challenge);
  assert.equal(creation.user.id, b64("user-1"));
  assert.equal(creation.user.displayName, "ada");
  assert.deepEqual(
    creation.pubKeyCredParams.map((p) => p.alg),
    [-8, -7, -257],
  );
  assert.deepEqual(creation.excludeCredentials, [
    { type: "public-key", id: "abc", transports: ["usb", "nfc"] },
    { type: "public-key", id: "def", transports: [] },
    { type: "public-key", id: "ghi", transports: [] },
  ]);
  assert.equal(creation.attestation, "none");
  assert.equal(
    registrationOptions({ rpId, rpName: "x", user: { id: "x", name: "ada" }, attestation: "direct" }).attestation,
    "direct",
  );
  assert.deepEqual(request.allowCredentials, []);
  assert.deepEqual(
    authenticationOptions({ rpId, allowCredentials: [{ credentialID: "abc", transports: "" }] }).allowCredentials,
    [{ type: "public-key", id: "abc", transports: [] }],
  );
  assert.equal(request.userVerification, "required");
  assert.throws(() => registrationOptions({ rpId, rpName: "x", user: { id: "x".repeat(65), name: "ada" } }));
});

describe("verifyRegistration rejects", () => {
  const challenge = "registration-challenge";
  const expected = { challenge, origin, rpId };

  for (const [name, overrides, message, extra] of [
    ["a wrong challenge", {}, /challenge mismatch/, { challenge: "other" }],
    ["a wrong origin", { origin: "https://evil.example" }, /origin mismatch/],
    ["a wrong rpId", { rpId: "evil.example" }, /rpId mismatch/],
    ["a missing UP flag", { flags: 0x44 }, /user not present/],
    ["a missing UV flag when required", { flags: 0x41 }, /user not verified/],
    ["a get() response", { type: "webauthn.get" }, /type is not webauthn.create/],
    ["attestation formats other than none and packed", { fmt: "tpm" }, /unsupported attestation format "tpm"/],
    ["a packed attestation without alg and sig", { fmt: "packed" }, /invalid packed attestation statement/],
    ["an empty credential id", { rawId: new Uint8Array() }, /credential id length/],
    ["a credential id over 1023 bytes", { rawId: new Uint8Array(1024) }, /credential id length/],
    ["bytes after the public key without the ED flag", { trailing: [0] }, /after the public key/],
    ["a BS flag without the BE flag", { flags: 0x55 }, /not backup eligible/],
  ] as [string, Overrides, RegExp, object?][]) {
    test(name, async () => {
      const device = await authenticator(-7);

      await assert.rejects(verifyRegistration(await device.create(challenge, overrides), { ...expected, ...extra }), {
        name: "PasskeyError",
        message,
      });
    });
  }

  test("nothing when UV is not required and missing", async () => {
    const device = await authenticator(-8);
    const response = await device.create(challenge, { flags: 0x41 });

    await verifyRegistration(response, { ...expected, requireUserVerification: false });
  });

  for (const [flags, deviceType, backedUp] of [
    [0x4d, "multiDevice", false],
    [0x5d, "multiDevice", true],
  ] as const) {
    test(`nothing for backup flags ${flags.toString(16)}: ${deviceType}, backed up ${backedUp}`, async () => {
      const device = await authenticator(-7);
      const { passkey } = await verifyRegistration(await device.create(challenge, { flags }), expected);

      assert.deepEqual([passkey.deviceType, passkey.backedUp], [deviceType, backedUp]);
    });
  }

  test("CBOR maps with a duplicate key", () => {
    // {1: 1, 1: 2}
    assert.throws(() => decodeCbor(new Uint8Array([0xa2, 0x01, 0x01, 0x01, 0x02]), 0), /duplicate map key/);
  });

  test("a mismatched credential id", async () => {
    const device = await authenticator(-8);

    await assert.rejects(verifyRegistration({ ...(await device.create(challenge)), id: "AAAA" }, expected), {
      message: /credential id/,
    });
  });
});

describe("verifyAuthentication rejects", () => {
  const challenge = "authentication-challenge";
  const expected = { challenge, origin, rpId };

  for (const [name, overrides, message, extra] of [
    ["a wrong challenge", {}, /challenge mismatch/, { challenge: "other" }],
    ["a wrong origin", { origin: "https://evil.example" }, /origin mismatch/],
    ["a wrong rpId", { rpId: "evil.example" }, /rpId mismatch/],
    ["a missing UP flag", { flags: 0x04 }, /user not present/],
    ["a missing UV flag when required", { flags: 0x01 }, /user not verified/],
    ["a create() response", { type: "webauthn.create" }, /type is not webauthn.get/],
    ["a BS flag without the BE flag", { flags: 0x15 }, /not backup eligible/],
    ["bytes after authData without the ED flag", { trailing: [0] }, /after authData/],
  ] as [string, Overrides, RegExp, object?][]) {
    test(name, async () => {
      const { device, passkey } = await registered(-7);

      await assert.rejects(
        verifyAuthentication(await device.get(challenge, overrides), { ...expected, ...extra }, passkey),
        { name: "PasskeyError", message },
      );
    });
  }

  for (const [stored, sent] of [
    [5, 5],
    [5, 3],
    [5, 0],
  ]) {
    test(`a sign count regression (stored ${stored}, sent ${sent})`, async () => {
      const { device, passkey } = await registered(-8);
      const response = await device.get(challenge, { counter: sent });

      await assert.rejects(verifyAuthentication(response, expected, { ...passkey, counter: stored! }), {
        message: /sign count/,
      });
    });
  }

  test("nothing for extensions with the ED flag", async () => {
    const { device, passkey } = await registered(-7);
    // 0xa0 is an empty CBOR map.
    const response = await device.get(challenge, { flags: 0x85, trailing: [0xa0] });

    assert.equal(await verifyAuthentication(response, expected, passkey), 1);
  });

  test("nothing when the authenticator has no counter (0 and 0)", async () => {
    const { device, passkey } = await registered(-8);

    assert.equal(await verifyAuthentication(await device.get(challenge, { counter: 0 }), expected, passkey), 0);
  });

  for (const [name, alg] of [
    ["ES256", -7],
    ["RS256", -257],
    ["EdDSA", -8],
  ] as const) {
    test(`a ${name} signature from another key`, async () => {
      const { passkey } = await registered(alg);
      const other = await authenticator(alg);
      const response = await other.get(challenge);

      await assert.rejects(verifyAuthentication({ ...response, id: passkey.credentialID }, expected, passkey), {
        message: /invalid signature/,
      });
    });
  }

  test("a response for another credential", async () => {
    const { device, passkey } = await registered(-8);
    const response = await device.get(challenge);

    await assert.rejects(verifyAuthentication({ ...response, id: "other" }, expected, passkey), {
      message: /credential id/,
    });
  });
});

const attestationKeys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
  "sign",
  "verify",
])) as CryptoKeyPair;
const certificate = await attestationCertificate(attestationKeys);
const caCertificate = await attestationCertificate(attestationKeys, { ca: true });
const otherAaguidCertificate = await attestationCertificate(attestationKeys, { aaguid: new Uint8Array(16) });
const noConstraintsCertificate = await attestationCertificate(attestationKeys, { ca: null });
const v1Certificate = await attestationCertificate(attestationKeys, { v1: true });

describe("packed attestation", () => {
  const challenge = "registration-challenge";
  const expected = { challenge, origin, rpId };
  const uuid = "00112233-4455-6677-8899-aabbccddeeff";

  for (const [name, alg] of [
    ["ES256", -7],
    ["RS256", -257],
    ["EdDSA", -8],
  ] as const) {
    test(`${name} self attestation`, async () => {
      const device = await authenticator(alg);
      const { attestation } = await verifyRegistration(await device.create(challenge, { packed: {} }), expected);

      assert.deepEqual(attestation, { fmt: "packed", aaguid: uuid, x5c: [] });
    });
  }

  test("full attestation returns the certificates, for the app to check their trust", async () => {
    const device = await authenticator(-7);

    for (const leaf of [certificate, await attestationCertificate(attestationKeys, { aaguid: null })]) {
      // Only the first certificate is the attestation certificate; the rest of the chain may be CAs.
      const x5c = [leaf, caCertificate];
      const response = await device.create(challenge, { packed: { key: attestationKeys.privateKey, x5c } });
      const { passkey, attestation } = await verifyRegistration(response, expected);

      assert.deepEqual(attestation, { fmt: "packed", aaguid: uuid, x5c: x5c.map(b64) });
      assert.equal(passkey.aaguid, uuid);
    }

    // The hand-built certificates are real X.509: Node (OpenSSL) reads them.
    assert.equal(new X509Certificate(certificate).ca, false);
    assert.equal(new X509Certificate(caCertificate).ca, true);
  });

  const key = attestationKeys.privateKey;

  for (const [name, packed, message] of [
    ["self attestation with another alg than the public key's", { alg: -257 }, /alg does not match/],
    ["self attestation signed by another key", { key }, /invalid attestation signature/],
    ["full attestation not signed by the certificate's key", { x5c: [certificate] }, /invalid attestation signature/],
    ["full attestation with an alg the certificate key cannot use", { key, x5c: [certificate], alg: -257 }, /alg -257/],
    ["a certificate AAGUID other than authData's", { key, x5c: [otherAaguidCertificate] }, /AAGUID does not match/],
    ["a CA certificate", { key, x5c: [caCertificate] }, /is a CA/],
    ["a certificate without basic constraints", { key, x5c: [noConstraintsCertificate] }, /no basic constraints/],
    ["a version 1 certificate", { key, x5c: [v1Certificate] }, /version 3/],
    [
      "x5c that is not a certificate",
      { key, x5c: [Buffer.from([0x30, 0x05, 0x02])] },
      /invalid attestation certificate/,
    ],
    ["an empty x5c", { key, x5c: [] }, /invalid packed attestation x5c/],
  ] as [string, Overrides["packed"], RegExp][]) {
    test(`rejects ${name}`, async () => {
      const device = await authenticator(-7);

      await assert.rejects(verifyRegistration(await device.create(challenge, { packed }), expected), {
        name: "PasskeyError",
        message,
      });
    });
  }
});
