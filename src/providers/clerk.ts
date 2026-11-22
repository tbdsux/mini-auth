import type { IdTokenClaims } from "../oidc.ts";
import { OidcProvider, type OidcProviderOptions } from "./oidc-provider.ts";

export type { OidcAuthorizeOptions as ClerkAuthorizeOptions } from "./oidc-provider.ts";

export interface ClerkClientOptions extends OidcProviderOptions {
  /** Your Clerk Frontend API URL, e.g. `https://clerk.example.com` or `https://<slug>.clerk.accounts.dev`. */
  issuer: string;
}

/** Clerk id_token claims; the `org_*` claims are set when the user has an active organization. */
export interface ClerkClaims extends IdTokenClaims {
  email?: string;
  email_verified?: boolean;
  name?: string;
  picture?: string;
  org_id?: string;
  org_slug?: string;
  org_role?: string;
}

/** Sign in with Clerk as an OAuth/OpenID Connect provider. */
export class ClerkClient extends OidcProvider {
  // oxlint-disable-next-line no-useless-constructor -- narrows the options type (issuer required)
  constructor(options: ClerkClientOptions) {
    super(options);
  }

  override verifyIdToken(idToken: string, options?: { nonce?: string }): Promise<ClerkClaims> {
    return super.verifyIdToken(idToken, options);
  }
}
