import {
  type AuthorizeOptions,
  type AuthorizeResult,
  type CallbackChecks,
  type FetchLike,
  OAuth2Client,
  type OAuth2Tokens,
} from "../client.ts";
import { OAuth2Error } from "../errors.ts";
import type { IdTokenClaims } from "../oidc.ts";

export const GOOGLE_ISSUER = "https://accounts.google.com";

export interface GoogleClientOptions {
  clientId: string;
  clientSecret?: string;
  /** Only accept accounts from this Google Workspace domain (checked against the id_token `hd` claim). */
  hostedDomain?: string;
  /** Use a Google-compatible server instead of Google, such as a local emulator. Its endpoints are discovered. */
  issuer?: string;
  fetch?: FetchLike;
}

export interface GoogleAuthorizeOptions extends Omit<AuthorizeOptions, "scopes"> {
  /** Defaults to `openid email profile`. */
  scopes?: string[];
  /** Ask for a refresh token. Sets `access_type=offline` and `prompt=consent`, since Google only issues one on consent. */
  offline?: boolean;
}

/** Google id_token claims. `email`, `name` and `picture` need the `email` and `profile` scopes. */
export interface GoogleClaims extends IdTokenClaims {
  email?: string;
  email_verified?: boolean;
  name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  locale?: string;
  /** Google Workspace domain; absent for consumer accounts. */
  hd?: string;
}

/** Google sign-in with Google's endpoints built in, so no discovery request is needed. */
export class GoogleClient extends OAuth2Client<GoogleClaims> {
  readonly hostedDomain: string | undefined;

  constructor({ hostedDomain, issuer, ...options }: GoogleClientOptions) {
    // Google's docs send the client credentials in the body; public clients (PKCE only) send none.
    const base = { ...options, authMethod: options.clientSecret ? "client_secret_post" : "none" } as const;

    super(
      issuer
        ? { ...base, issuer }
        : {
            ...base,
            issuer: GOOGLE_ISSUER,
            // Google documents both forms for the id_token `iss`.
            idTokenIssuers: [GOOGLE_ISSUER, "accounts.google.com"],
            authorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
            tokenEndpoint: "https://oauth2.googleapis.com/token",
            revocationEndpoint: "https://oauth2.googleapis.com/revoke",
            jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
          },
    );
    this.hostedDomain = hostedDomain;
  }

  override authorize({
    scopes = ["openid", "email", "profile"],
    offline,
    params,
    ...options
  }: GoogleAuthorizeOptions): Promise<AuthorizeResult> {
    return super.authorize({
      ...options,
      scopes,
      params: {
        ...(offline && { access_type: "offline", prompt: "consent" }),
        // `hd` only filters the account picker; verifyIdToken enforces it.
        ...(this.hostedDomain && { hd: this.hostedDomain }),
        ...params,
      },
    });
  }

  override async callback(
    callback: string | URL | URLSearchParams,
    checks: CallbackChecks,
  ): Promise<OAuth2Tokens<GoogleClaims>> {
    const tokens = await super.callback(callback, checks);

    // Without an id_token there is no `hd` claim to check.
    if (this.hostedDomain && !tokens.idTokenClaims) {
      throw new OAuth2Error("invalid_id_token", "hostedDomain needs an id_token: request the `openid` scope");
    }

    return tokens;
  }

  override async verifyIdToken(idToken: string, options?: { nonce?: string }): Promise<GoogleClaims> {
    const claims = await super.verifyIdToken(idToken, options);

    // Domains are case-insensitive.
    if (this.hostedDomain && claims.hd?.toLowerCase() !== this.hostedDomain.toLowerCase()) {
      throw new OAuth2Error("invalid_id_token", `Account is not in the ${this.hostedDomain} domain`);
    }

    return claims;
  }
}
