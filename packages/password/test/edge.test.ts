// Runs the built library inside workerd (Cloudflare Workers' runtime) via Miniflare. Needs `pnpm build` first.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { Miniflare } from "miniflare";
import { verify } from "../src/index.ts";

let worker: Miniflare;

before(() => {
  worker = new Miniflare({
    modules: true,
    modulesRoot: new URL("..", import.meta.url).pathname,
    // The package is `"type": "module"`, which Miniflare doesn't read; bundlers like Wrangler do.
    modulesRules: [{ type: "ESModule", include: ["**/*.js"] }],
    scriptPath: new URL("edge-worker.js", import.meta.url).pathname,
    compatibilityDate: "2026-07-01",
  });
});

after(async () => {
  await worker?.dispose();
});

/** Calls the worker; it runs `action` with the library and returns JSON, or the error it hit. */
async function inWorker<T>(action: string, input: object): Promise<T> {
  const res = await worker.dispatchFetch("http://worker/", {
    method: "POST",
    body: JSON.stringify({ action, ...input }),
  });
  const data = (await res.json()) as T & { error?: string };

  if (data.error) assert.fail(`in workerd: ${data.error}`);

  return data;
}

test("hash and verify run inside workerd with the default iterations, and agree with Node", async () => {
  const { stored } = await inWorker<{ stored: string }>("hash", { password: "correct horse" });

  assert.match(stored, /^\$pbkdf2-sha512\$i=100000\$/);
  assert.ok((await inWorker<{ ok: boolean }>("verify", { password: "correct horse", stored })).ok);
  assert.equal((await inWorker<{ ok: boolean }>("verify", { password: "wrong", stored })).ok, false);
  assert.ok(await verify("correct horse", stored));
});

test("scrypt runs inside workerd with the default settings, and agrees with Node", async () => {
  const { stored } = await inWorker<{ stored: string }>("hash", {
    password: "correct horse",
    options: { algorithm: "scrypt" },
  });

  assert.match(stored, /^\$scrypt\$ln=14,r=8,p=5\$/);
  assert.ok((await inWorker<{ ok: boolean }>("verify", { password: "correct horse", stored })).ok);
  assert.ok(await verify("correct horse", stored));
});
