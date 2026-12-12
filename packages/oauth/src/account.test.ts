import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { type OAuth2Tokens, toAccount } from "./index.ts";

const T = 1_700_000_000_000;

test("toAccount maps tokens to an account row, the way Better Auth stores them", (t) => {
  t.after(() => mock.timers.reset());
  mock.timers.enable({ apis: ["Date"], now: T });

  const tokens: OAuth2Tokens = {
    accessToken: "at",
    tokenType: "Bearer",
    refreshToken: "rt",
    expiresAt: new Date(T + 3600_000),
    scopes: ["openid", "email"],
    idToken: "id.token.sig",
    raw: { refresh_token_expires_in: 15_897_600 },
  };
  const { id, ...row } = toAccount({ providerId: "google", accountId: "1234", tokens });

  assert.match(id, /^[\da-f-]{36}$/);
  assert.deepEqual(row, {
    providerId: "google",
    accountId: "1234",
    accessToken: "at",
    refreshToken: "rt",
    idToken: "id.token.sig",
    accessTokenExpiresAt: new Date(T + 3600_000),
    refreshTokenExpiresAt: new Date(T + 15_897_600_000),
    scope: "openid,email",
    createdAt: new Date(T),
    updatedAt: new Date(T),
  });
});

test("toAccount leaves what the provider didn't send as null", () => {
  const row = toAccount({
    providerId: "github",
    accountId: "583231",
    tokens: { accessToken: "at", tokenType: "bearer", raw: { refresh_token_expires_in: "soon" } },
  });

  assert.equal(row.refreshToken, null);
  assert.equal(row.idToken, null);
  assert.equal(row.accessTokenExpiresAt, null);
  assert.equal(row.refreshTokenExpiresAt, null);
  assert.equal(row.scope, null);
});
