import { isObject, OAuth2Error, str } from "../errors.ts";
import { OidcProvider, type OidcProviderOptions } from "./oidc-provider.ts";

export type { OidcAuthorizeOptions as VercelAuthorizeOptions } from "./oidc-provider.ts";

export interface VercelClientOptions extends OidcProviderOptions {
  /** Web host for sign-in and the issuer. Defaults to `https://vercel.com`; set it for an emulator. */
  baseUrl?: string;
  /** API host. Defaults to `https://api.vercel.com`. */
  apiUrl?: string;
}

export interface VercelUser {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  preferred_username?: string;
  picture?: string;
  [claim: string]: unknown;
}

/** Sign in with Vercel (OpenID Connect). */
export class VercelClient extends OidcProvider {
  readonly apiUrl: string;

  constructor({ baseUrl = "https://vercel.com", apiUrl = "https://api.vercel.com", ...options }: VercelClientOptions) {
    baseUrl = baseUrl.replace(/\/+$/, "");
    apiUrl = apiUrl.replace(/\/+$/, "");
    super({
      ...options,
      issuer: baseUrl,
      authorizationEndpoint: `${baseUrl}/oauth/authorize`,
      tokenEndpoint: `${apiUrl}/login/oauth/token`,
      revocationEndpoint: `${apiUrl}/login/oauth/token/revoke`,
      jwksUri: `${baseUrl}/.well-known/jwks`,
      authMethod: options.clientSecret ? "client_secret_post" : "none",
    });
    this.apiUrl = apiUrl;
  }

  /** The signed-in user from Vercel's userinfo endpoint. */
  async getUser(accessToken: string): Promise<VercelUser> {
    const res = await this.fetch(`${this.apiUrl}/login/oauth/userinfo`, {
      headers: { authorization: `Bearer ${accessToken}` },
    });
    const data: unknown = await res.json().catch(() => undefined);

    if (!res.ok || !isObject(data) || !str(data.sub)) {
      throw new OAuth2Error(res.status === 401 ? "invalid_token" : "server_error", `HTTP ${res.status}`, res.status);
    }

    return data as VercelUser;
  }
}
