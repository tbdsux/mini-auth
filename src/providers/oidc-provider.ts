import { type AuthorizeOptions, type AuthorizeResult, type FetchLike, OAuth2Client } from "../client.ts";

export interface OidcProviderOptions {
  clientId: string;
  clientSecret?: string;
  fetch?: FetchLike;
}

export interface OidcAuthorizeOptions extends Omit<AuthorizeOptions, "scopes"> {
  /** Defaults to `openid profile email`. */
  scopes?: string[];
  /** Ask for a refresh token by adding the `offline_access` scope. */
  offline?: boolean;
}

/** Shared base for OpenID Connect providers: default scopes and `offline` access. */
export class OidcProvider extends OAuth2Client {
  override authorize({
    scopes = ["openid", "profile", "email"],
    offline,
    ...options
  }: OidcAuthorizeOptions): Promise<AuthorizeResult> {
    return super.authorize({ ...options, scopes: offline ? [...scopes, "offline_access"] : scopes });
  }
}
