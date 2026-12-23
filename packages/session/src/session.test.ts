import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { seal, unseal } from "./index.ts";

const oldSecret = "old-secret-old-secret-old-secret-0";
const newSecret = "new-secret-new-secret-new-secret-1";

test("round-trips JSON data in a compact token", async () => {
  const data = { userId: 42, roles: ["admin"], name: "Zoë" };
  const token = await seal(data, { secrets: [newSecret], maxAge: 60 });

  assert.match(token, /^v1\.[\w-]{8}\.[\w-]+$/);

  assert.deepEqual(await unseal(token, { secrets: [newSecret] }), data);

  assert.notEqual(await seal(data, { secrets: [newSecret], maxAge: 60 }), token, "random IV");
});

test("returns null for tampered or malformed tokens", async () => {
  const token = await seal({ admin: false }, { secrets: [newSecret], maxAge: 60 });
  const [version, kid, body] = token.split(".") as [string, string, string];
  const i = body.length >> 1;
  const flipped = body.slice(0, i) + (body[i] === "A" ? "B" : "A") + body.slice(i + 1);

  for (const bad of [
    `${version}.${kid}.${flipped}`,
    `v2.${kid}.${body}`,
    `${version}.${kid}.${body.slice(0, 10)}`,
    `${version}.${kid}.${body}.extra`,
    `${version}.${kid}.!!!`,
    "",
    null,
    undefined,
  ]) {
    assert.equal(await unseal(bad, { secrets: [newSecret] }), null, String(bad));
  }
});

test("returns null once expired", async (t) => {
  t.after(() => mock.timers.reset());
  mock.timers.enable({ apis: ["Date"], now: 1_000_000 });

  const token = await seal("hi", { secrets: [newSecret], maxAge: 60 });

  mock.timers.tick(59_999);

  assert.equal(await unseal(token, { secrets: [newSecret] }), "hi");

  mock.timers.tick(1);

  assert.equal(await unseal(token, { secrets: [newSecret] }), null);
});

test("rotation: the first secret encrypts, every secret decrypts", async () => {
  const oldToken = await seal("old", { secrets: [oldSecret], maxAge: 60 });
  const newToken = await seal("new", { secrets: [newSecret, oldSecret], maxAge: 60 });

  assert.equal(await unseal(oldToken, { secrets: [newSecret, oldSecret] }), "old");

  assert.equal(await unseal(newToken, { secrets: [newSecret] }), "new");

  assert.equal(await unseal(newToken, { secrets: [oldSecret] }), null, "sealed with the new secret");

  assert.equal(await unseal(oldToken, { secrets: [newSecret] }), null, "old secret retired");
});

test("a token only unseals with the purpose it was sealed for", async () => {
  const secrets = [newSecret];
  const token = await seal("hi", { secrets, maxAge: 60, purpose: "idp_pending" });

  assert.equal(await unseal(token, { secrets, purpose: "idp_pending" }), "hi");

  for (const purpose of ["idp", "", undefined]) assert.equal(await unseal(token, { secrets, purpose }), null, purpose);
});

test("a token sealed without a purpose only unseals without one", async () => {
  const secrets = [newSecret];
  const token = await seal("hi", { secrets, maxAge: 60 });

  assert.equal(await unseal(token, { secrets }), "hi");

  for (const purpose of ["idp", ""]) assert.equal(await unseal(token, { secrets, purpose }), null, purpose);
});

test("seal(undefined) unseals to null", async () => {
  assert.equal(
    await unseal(await seal(undefined, { secrets: [newSecret], maxAge: 60 }), { secrets: [newSecret] }),
    null,
  );
});

test("rejects weak secrets and bad maxAge", async () => {
  await assert.rejects(seal(1, { secrets: [], maxAge: 60 }), /secrets/);
  await assert.rejects(seal(1, { secrets: ["short"], maxAge: 60 }), /secrets/);
  await assert.rejects(unseal("v1.a.b", { secrets: ["short"] }), /secrets/);
  await assert.rejects(seal(1, { secrets: [newSecret], maxAge: 0 }), /maxAge/);
  await assert.rejects(seal(1, { secrets: [newSecret], maxAge: Infinity }), /maxAge/);
});
