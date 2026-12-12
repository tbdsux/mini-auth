import assert from "node:assert/strict";
import { test } from "node:test";
import { VercelClient } from "./vercel.ts";

test("a public client (no secret) sends only its client_id", async () => {
  const bodies: URLSearchParams[] = [];
  const vercel = new VercelClient({
    clientId: "oac_app",
    fetch: async (_input, init) => {
      bodies.push(new URLSearchParams(String(init?.body)));

      return Response.json({ access_token: "vca" });
    },
  });

  await vercel.refresh("rt");
  assert.equal(bodies[0]?.get("client_id"), "oac_app");
  assert.equal(bodies[0]?.has("client_secret"), false);
});
