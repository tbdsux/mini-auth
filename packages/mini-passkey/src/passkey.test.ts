import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { decodeCbor } from "./cbor.ts";
import {
  authenticationOptions,
  type AuthenticationResponse,
  type Credential,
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
  /** Bytes appended after the COSE public key. */
  trailing?: number[];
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
        new Uint8Array(16),
        length,
        credentialId,
        cbor(new Map(cose)),
        Buffer.from(o.trailing ?? []),
      ]);
      const attestationObject = cbor({
        fmt: o.fmt ?? "none",
        attStmt: {},
        authData: await authData(o, 0x45, 0, attested),
      });

      return {
        id,
        type: "public-key",
        response: {
          clientDataJSON: b64(clientData("webauthn.create", challenge, o)),
          attestationObject: b64(attestationObject),
          transports: ["internal", "hybrid"],
        },
      };
    },

    async get(challenge: string, o: Overrides = {}): Promise<AuthenticationResponse> {
      const json = clientData("webauthn.get", challenge, o);
      const data = await authData(o, 0x05, o.counter ?? ++counter);
      const signed = Buffer.concat([data, await sha256(json)]);
      const params = alg === -7 ? { name: "ECDSA", hash: "SHA-256" } : generate;
      const signature = new Uint8Array(await crypto.subtle.sign(params, privateKey, signed));

      return {
        id,
        type: "public-key",
        response: {
          clientDataJSON: b64(json),
          authenticatorData: b64(data),
          signature: b64(alg === -7 ? toDer(signature) : signature),
          userHandle: null,
        },
      };
    },
  };
}

async function registered(alg: Alg) {
  const device = await authenticator(alg);
  const { challenge } = registrationOptions({ rpId, rpName: "Example", user: { id: "user-1", name: "ada" } });
  const credential = await verifyRegistration(await device.create(challenge), { challenge, origin, rpId });

  return { device, credential };
}

for (const [name, alg] of [
  ["ES256", -7],
  ["RS256", -257],
  ["EdDSA", -8],
] as const) {
  test(`${name}: register, then sign in twice`, async () => {
    const { device, credential } = await registered(alg);

    assert.deepEqual({ ...credential, publicKey: typeof credential.publicKey }, {
      credentialId: device.id,
      publicKey: "string",
      algorithm: alg,
      signCount: 0,
      transports: ["internal", "hybrid"],
    } satisfies Record<keyof Credential, unknown>);

    // Persist and reload, as a database would.
    const stored = JSON.parse(JSON.stringify(credential)) as Credential;

    for (const expectedCount of [1, 2]) {
      const { challenge } = authenticationOptions({ rpId, allowCredentials: [{ id: stored.credentialId }] });
      const response = await device.get(challenge);

      stored.signCount = await verifyAuthentication(response, { challenge, origin, rpId }, stored);

      assert.equal(stored.signCount, expectedCount);
    }
  });
}

test("options carry a random challenge and the WebAuthn JSON shape", () => {
  const creation = registrationOptions({
    rpId,
    rpName: "Example",
    user: { id: "user-1", name: "ada" },
    excludeCredentials: [{ id: "abc", transports: ["usb"] }],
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
  assert.deepEqual(creation.excludeCredentials, [{ type: "public-key", id: "abc", transports: ["usb"] }]);
  assert.equal(creation.attestation, "none");
  assert.deepEqual(request.allowCredentials, []);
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
    ["attestation formats other than none", { fmt: "packed" }, /unsupported attestation format "packed"/],
    ["an empty credential id", { rawId: new Uint8Array() }, /credential id length/],
    ["a credential id over 1023 bytes", { rawId: new Uint8Array(1024) }, /credential id length/],
    ["bytes after the public key without the ED flag", { trailing: [0] }, /after the public key/],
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
  ] as [string, Overrides, RegExp, object?][]) {
    test(name, async () => {
      const { device, credential } = await registered(-7);

      await assert.rejects(
        verifyAuthentication(await device.get(challenge, overrides), { ...expected, ...extra }, credential),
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
      const { device, credential } = await registered(-8);
      const response = await device.get(challenge, { counter: sent });

      await assert.rejects(verifyAuthentication(response, expected, { ...credential, signCount: stored! }), {
        message: /sign count/,
      });
    });
  }

  test("nothing when the authenticator has no counter (0 and 0)", async () => {
    const { device, credential } = await registered(-8);

    assert.equal(await verifyAuthentication(await device.get(challenge, { counter: 0 }), expected, credential), 0);
  });

  for (const [name, alg] of [
    ["ES256", -7],
    ["RS256", -257],
    ["EdDSA", -8],
  ] as const) {
    test(`a ${name} signature from another key`, async () => {
      const { credential } = await registered(alg);
      const other = await authenticator(alg);
      const response = await other.get(challenge);

      await assert.rejects(verifyAuthentication({ ...response, id: credential.credentialId }, expected, credential), {
        message: /invalid signature/,
      });
    });
  }

  test("a response for another credential", async () => {
    const { device, credential } = await registered(-8);
    const response = await device.get(challenge);

    await assert.rejects(verifyAuthentication({ ...response, id: "other" }, expected, credential), {
      message: /credential id/,
    });
  });
});
