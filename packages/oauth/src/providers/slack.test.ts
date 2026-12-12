import assert from "node:assert/strict";
import { test } from "node:test";
import { SlackClient } from "./slack.ts";

const redirectUri = "https://app.test/callback";

test("authorize needs a bot scope and ignores a trailing slash on baseUrl", async () => {
  const slack = new SlackClient({ clientId: "1.2", clientSecret: "s", baseUrl: "https://slack.com/" });
  const { url } = await slack.authorize({ redirectUri, scopes: ["chat:write"], userScopes: ["search:read"] });

  assert.equal(url.origin + url.pathname, "https://slack.com/oauth/v2/authorize");
  assert.equal(url.searchParams.get("user_scope"), "search:read");
  await assert.rejects(slack.authorize({ redirectUri, scopes: [], userScopes: ["search:read"] }), /bot scope/);
});
