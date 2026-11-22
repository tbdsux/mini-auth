import type { IdTokenClaims } from "../oidc.ts";
import { OidcProvider, type OidcProviderOptions } from "./oidc-provider.ts";

export type { OidcAuthorizeOptions as MicrosoftAuthorizeOptions } from "./oidc-provider.ts";

const AUTHORITY = "https://login.microsoftonline.com";
const CONSUMERS = "9188040d-6c67-4c5b-b112-36a304b66dad"; // tenant of personal Microsoft accounts
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface MicrosoftClientOptions extends OidcProviderOptions {
  /** `common` (default: work, school and personal accounts), `organizations`, `consumers`, or a tenant ID or domain. */
  tenant?: string;
  /** A Microsoft-compatible issuer instead, such as a local emulator. Its endpoints are discovered. */
  issuer?: string;
}

/** Microsoft identity platform (v2.0) id_token claims. */
export interface MicrosoftClaims extends IdTokenClaims {
  /** Tenant the account belongs to. */
  tid?: string;
  /** Object ID: stable across apps in the tenant. */
  oid?: string;
  preferred_username?: string;
  /** Not verified by Microsoft and editable by tenant admins: identify users by `sub`, or `oid` + `tid`. */
  email?: string;
  name?: string;
}

function admits(tenant: string, tid: string): boolean {
  if (tenant === "consumers") return tid === CONSUMERS;

  if (tenant === "organizations") return tid !== CONSUMERS;

  return !GUID.test(tenant) || tid === tenant;
}

/** Sign in with Microsoft Entra ID (work and school) and personal Microsoft accounts. */
export class MicrosoftClient extends OidcProvider {
  constructor({ tenant = "common", issuer, ...options }: MicrosoftClientOptions) {
    super(
      issuer
        ? { ...options, issuer }
        : {
            ...options,
            authorizationEndpoint: `${AUTHORITY}/${tenant}/oauth2/v2.0/authorize`,
            tokenEndpoint: `${AUTHORITY}/${tenant}/oauth2/v2.0/token`,
            jwksUri: `${AUTHORITY}/${tenant}/discovery/v2.0/keys`,
            // The issuer embeds the account's tenant, so it is checked against the token's own `tid`.
            // `consumers`, `organizations` or a tenant ID must also match; a domain name can't be compared to `tid`.
            idTokenIssuers: (iss, claims) =>
              typeof claims.tid === "string" && iss === `${AUTHORITY}/${claims.tid}/v2.0` && admits(tenant, claims.tid),
          },
    );
  }

  override verifyIdToken(idToken: string, options?: { nonce?: string }): Promise<MicrosoftClaims> {
    return super.verifyIdToken(idToken, options);
  }
}
