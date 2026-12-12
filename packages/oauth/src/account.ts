import type { OAuth2Tokens } from "./client.ts";

/** A row of Better Auth's `account` table for an OAuth sign-in, without `userId`, which the app adds. */
export interface AccountRow {
  id: string;
  /** Your name for the provider, e.g. "github". */
  providerId: string;
  /** The user's id at the provider. */
  accountId: string;
  accessToken: string;
  refreshToken: string | null;
  idToken: string | null;
  accessTokenExpiresAt: Date | null;
  refreshTokenExpiresAt: Date | null;
  /** Granted scopes, comma-separated as Better Auth stores them. */
  scope: string | null;
  createdAt: Date;
  updatedAt: Date;
}

/**
 * The `account` row for `tokens` from `providerId`, whose user id there is `accountId`: the id_token's `sub`, or the
 * provider's own user id (GitHub's `id`). Tokens are copied as they are: encrypt them before storing, or drop them if
 * you never call the provider later.
 */
export function toAccount({
  providerId,
  accountId,
  tokens,
}: {
  providerId: string;
  accountId: string;
  tokens: OAuth2Tokens;
}): AccountRow {
  const now = new Date();
  // Sent by GitHub Apps with expiring user tokens, among others.
  const refreshExpiresIn = Number(tokens.raw.refresh_token_expires_in);

  return {
    id: crypto.randomUUID(),
    providerId,
    accountId,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken ?? null,
    idToken: tokens.idToken ?? null,
    accessTokenExpiresAt: tokens.expiresAt ?? null,
    refreshTokenExpiresAt: refreshExpiresIn > 0 ? new Date(now.getTime() + refreshExpiresIn * 1000) : null,
    scope: tokens.scopes?.join(",") ?? null,
    createdAt: now,
    updatedAt: now,
  };
}
