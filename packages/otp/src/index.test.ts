import assert from "node:assert/strict";
import { test } from "node:test";
import {
  base32Decode,
  base32Encode,
  generateRecoveryCodes,
  generateSecret,
  hashRecoveryCodes,
  hotp,
  otpauthUri,
  redeemRecoveryCode,
  totp,
  verifyTotp,
} from "./index.ts";

const ascii = (text: string) => base32Encode(new TextEncoder().encode(text));

test("base32 matches RFC 4648 vectors and round-trips", () => {
  const vectors = {
    "": "",
    f: "MY",
    fo: "MZXQ",
    foo: "MZXW6",
    foob: "MZXW6YQ",
    fooba: "MZXW6YTB",
    foobar: "MZXW6YTBOI",
  };

  for (const [text, encoded] of Object.entries(vectors)) {
    assert.equal(ascii(text), encoded);
    assert.equal(new TextDecoder().decode(base32Decode(encoded)), text);
  }

  assert.equal(new TextDecoder().decode(base32Decode("mzxw6ytboi======")), "foobar");
  assert.throws(() => base32Decode("MZ1"), /invalid base32/);
  assert.equal(base32Decode(generateSecret()).length, 20);
  assert.equal(base32Decode(generateSecret(32)).length, 32);

  for (const bytes of [0, -1, 1.5, Number.NaN]) assert.throws(() => generateSecret(bytes), /positive integer/);
});

test("hotp matches RFC 4226 Appendix D", async () => {
  const secret = ascii("12345678901234567890");
  const expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];

  for (const [counter, code] of expected.entries()) assert.equal(await hotp(secret, counter), code);
});

test("totp matches RFC 6238 Appendix B", async () => {
  const secrets = {
    "SHA-1": ascii("12345678901234567890"),
    "SHA-256": ascii("12345678901234567890123456789012"),
    "SHA-512": ascii("1234567890123456789012345678901234567890123456789012345678901234"),
  } as const;

  const vectors: [number, string, string, string][] = [
    [59, "94287082", "46119246", "90693936"],
    [1111111109, "07081804", "68084774", "25091201"],
    [1111111111, "14050471", "67062674", "99943326"],
    [1234567890, "89005924", "91819424", "93441116"],
    [2000000000, "69279037", "90698825", "38618901"],
    [20000000000, "65353130", "77737706", "47863826"],
  ];

  for (const [seconds, ...codes] of vectors) {
    for (const [i, algorithm] of (["SHA-1", "SHA-256", "SHA-512"] as const).entries()) {
      assert.equal(await totp(secrets[algorithm], { algorithm, digits: 8, time: seconds * 1000 }), codes[i]);
    }
  }
});

test("verifyTotp returns the matched step within the window", async () => {
  const secret = generateSecret();
  const time = 1_700_000_000_000;
  const step = Math.floor(time / 30_000);
  const previous = await totp(secret, { time: time - 30_000 });

  assert.equal(await verifyTotp(await totp(secret, { time }), secret, { time }), step);
  assert.equal(await verifyTotp(previous, secret, { time }), step - 1);
  assert.equal(await verifyTotp(previous, secret, { time, window: 0 }), null);
  assert.equal(await verifyTotp(await totp(secret, { time: time + 60_000 }), secret, { time }), null);
  assert.equal(await verifyTotp("12345", secret, { time }), null);
  await assert.rejects(verifyTotp("0", secret, { time, digits: 0 }), /digits/);
  await assert.rejects(verifyTotp(previous, secret, { time, window: -1 }), /window/);
  await assert.rejects(verifyTotp(previous, secret, { time, period: -30 }), /period/);
  await assert.rejects(verifyTotp(previous, secret, { time, period: Number.NaN }), /period/);
  await assert.rejects(totp(secret, { time, period: 0 }), /period/);

  for (const bad of [Number.NaN, Infinity, -Infinity]) {
    await assert.rejects(verifyTotp(previous, secret, { time: bad }), /time/, String(bad));
  }

  assert.equal(await verifyTotp(previous, secret, { time: -1e300 }), null, "returns instead of spinning");
});

test("otpauthUri encodes label and parameters", () => {
  assert.equal(
    otpauthUri({ secret: "JBSWY3DPEHPK3PXP", issuer: "Acme Co", account: "a@b.com" }),
    "otpauth://totp/Acme%20Co:a%40b.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Co&algorithm=SHA1&digits=6&period=30",
  );
});

test("generateRecoveryCodes returns distinct readable codes", () => {
  const codes = generateRecoveryCodes(8);

  assert.equal(codes.length, 8);
  assert.equal(new Set(codes).size, 8);

  for (const code of codes) assert.match(code, /^[0-9a-hjkmnp-tv-z]{5}-[0-9a-hjkmnp-tv-z]{5}$/);
});

test("redeemRecoveryCode accepts each hashed code once", async () => {
  const codes = generateRecoveryCodes(3);
  const backupCodes = await hashRecoveryCodes(codes);
  const hashes: string[] = JSON.parse(backupCodes);

  assert.equal(hashes.length, 3);

  for (const stored of hashes) assert.match(stored, /^\$pbkdf2-sha512\$/);

  const remaining = await redeemRecoveryCode(` ${codes[1]?.toUpperCase()} `, backupCodes);

  assert.deepEqual(JSON.parse(remaining ?? "null"), [hashes[0], hashes[2]]);
  assert.equal(await redeemRecoveryCode(codes[1] ?? "", remaining ?? ""), null, "used once");
  assert.equal(await redeemRecoveryCode("00000-00000", backupCodes), null);

  for (const malformed of ["", "not json", "{}", '"x"', "[1]", "null"]) {
    assert.equal(await redeemRecoveryCode(codes[0] ?? "", malformed), null, malformed);
  }
});
