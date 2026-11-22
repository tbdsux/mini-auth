import type { IdTokenClaims } from "../oidc.ts";
import { OidcProvider, type OidcProviderOptions } from "./oidc-provider.ts";

export type { OidcAuthorizeOptions as CognitoAuthorizeOptions } from "./oidc-provider.ts";

export type CognitoClientOptions = OidcProviderOptions &
  (
    | { region: string; userPoolId: string; issuer?: never }
    /** A Cognito-compatible issuer instead, such as a local emulator. */
    | { issuer: string; region?: never; userPoolId?: never }
  );

/** Cognito id_token claims. */
export interface CognitoClaims extends IdTokenClaims {
  "cognito:username"?: string;
  "cognito:groups"?: string[];
  email?: string;
  email_verified?: boolean;
  token_use?: "id";
}

/**
 * Amazon Cognito user pool sign-in (OpenID Connect). Discovery points the client at
 * your pool's hosted UI domain, so only the region and pool ID are needed.
 */
export class CognitoClient extends OidcProvider {
  constructor({ region, userPoolId, issuer, ...options }: CognitoClientOptions) {
    super({ ...options, issuer: issuer ?? `https://cognito-idp.${region}.amazonaws.com/${userPoolId}` });
  }

  override verifyIdToken(idToken: string, options?: { nonce?: string }): Promise<CognitoClaims> {
    return super.verifyIdToken(idToken, options);
  }
}
