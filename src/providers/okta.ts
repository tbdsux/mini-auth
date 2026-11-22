import { OidcProvider, type OidcProviderOptions } from "./oidc-provider.ts";

export type { OidcAuthorizeOptions as OktaAuthorizeOptions } from "./oidc-provider.ts";

export interface OktaClientOptions extends OidcProviderOptions {
  /**
   * Your authorization server, e.g. `https://dev-123.okta.com/oauth2/default`,
   * or the org server `https://dev-123.okta.com`. Endpoints are discovered from it.
   */
  issuer: string;
}

/** Okta sign-in (OpenID Connect). */
export class OktaClient extends OidcProvider {
  // oxlint-disable-next-line no-useless-constructor -- narrows the options type (issuer required)
  constructor(options: OktaClientOptions) {
    super(options);
  }
}
