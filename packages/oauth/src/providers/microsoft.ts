import { isObject, OAuth2Error, str } from "../errors.ts";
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

/** `tid` in lowercase. */
function admits(tenant: string, tid: string): boolean {
  if (tenant === "consumers") return tid === CONSUMERS;

  if (tenant === "organizations") return tid !== CONSUMERS;

  // A domain name can't be compared to `tid` here; verifyIdToken resolves it to the tenant ID.
  return !GUID.test(tenant) || tid === tenant.toLowerCase();
}

/** Sign in with Microsoft Entra ID (work and school) and personal Microsoft accounts. */
export class MicrosoftClient extends OidcProvider<MicrosoftClaims> {
  /** Set when `tenant` is a domain name such as `contoso.onmicrosoft.com`. */
  readonly #domain: string | undefined;
  #tenantId: Promise<string> | undefined;

  constructor({ tenant = "common", issuer, ...options }: MicrosoftClientOptions) {
    super(
      issuer
        ? { ...options, issuer }
        : {
            ...options,
            authorizationEndpoint: `${AUTHORITY}/${tenant}/oauth2/v2.0/authorize`,
            tokenEndpoint: `${AUTHORITY}/${tenant}/oauth2/v2.0/token`,
            jwksUri: `${AUTHORITY}/${tenant}/discovery/v2.0/keys`,
            deviceAuthorizationEndpoint: `${AUTHORITY}/${tenant}/oauth2/v2.0/devicecode`,
            endSessionEndpoint: `${AUTHORITY}/${tenant}/oauth2/v2.0/logout`,
            // The issuer embeds the account's tenant, so it is checked against the token's own `tid`.
            // `consumers`, `organizations` or a tenant ID must also match.
            idTokenIssuers: (iss, claims) =>
              typeof claims.tid === "string" &&
              iss === `${AUTHORITY}/${claims.tid}/v2.0` &&
              admits(tenant, claims.tid.toLowerCase()),
          },
    );
    this.#domain =
      !issuer && !["common", "organizations", "consumers"].includes(tenant) && !GUID.test(tenant) ? tenant : undefined;
  }

  override async verifyIdToken(idToken: string, options?: { nonce?: string }): Promise<MicrosoftClaims> {
    const claims = await super.verifyIdToken(idToken, options);

    if (this.#domain && claims.tid?.toLowerCase() !== (await this.#resolveTenantId(this.#domain))) {
      throw new OAuth2Error("invalid_id_token", `id_token is not from the ${this.#domain} tenant`);
    }

    return claims;
  }

  /** Looks up a domain's tenant ID from its discovery document, whose issuer embeds the ID. */
  #resolveTenantId(domain: string): Promise<string> {
    this.#tenantId ??= (async () => {
      const res = await this.fetch(`${AUTHORITY}/${domain}/v2.0/.well-known/openid-configuration`);
      const data: unknown = await res.json().catch(() => undefined);
      const id = isObject(data)
        ? str(data.issuer)?.match(/^https:\/\/login\.microsoftonline\.com\/([^/]+)\/v2\.0$/)?.[1]
        : undefined;

      if (!res.ok || !id || !GUID.test(id)) {
        throw new OAuth2Error("invalid_response", `Could not resolve the tenant ID of ${domain}`, res.status);
      }

      return id.toLowerCase();
    })().catch((error: unknown) => {
      this.#tenantId = undefined;
      throw error;
    });

    return this.#tenantId;
  }
}
