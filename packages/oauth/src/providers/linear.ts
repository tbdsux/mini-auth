import { type AuthorizeOptions, type AuthorizeResult, type FetchLike, OAuth2Client } from "../client.ts";
import { isObject, OAuth2Error, str } from "../errors.ts";

export interface LinearClientOptions {
  clientId: string;
  clientSecret: string;
  /** Web host for sign-in. Defaults to `https://linear.app`; set it for an emulator. */
  baseUrl?: string;
  /** API host. Defaults to `https://api.linear.app`. */
  apiUrl?: string;
  fetch?: FetchLike;
}

export interface LinearAuthorizeOptions extends Omit<AuthorizeOptions, "scopes"> {
  /** Defaults to `read`. */
  scopes?: string[];
}

export interface LinearViewer {
  id: string;
  name: string;
  displayName?: string;
  email: string;
  avatarUrl?: string | null;
}

/** Linear OAuth. Linear has no OpenID Connect: identity comes from `getViewer`. */
export class LinearClient extends OAuth2Client {
  readonly apiUrl: string;

  constructor({ baseUrl = "https://linear.app", apiUrl = "https://api.linear.app", ...options }: LinearClientOptions) {
    baseUrl = baseUrl.replace(/\/+$/, "");
    apiUrl = apiUrl.replace(/\/+$/, "");
    super({
      ...options,
      authorizationEndpoint: `${baseUrl}/oauth/authorize`,
      tokenEndpoint: `${apiUrl}/oauth/token`,
      revocationEndpoint: `${apiUrl}/oauth/revoke`,
      authMethod: "client_secret_post",
      scopeSeparator: ",",
    });
    this.apiUrl = apiUrl;
  }

  override authorize({ scopes = ["read"], ...options }: LinearAuthorizeOptions): Promise<AuthorizeResult> {
    return super.authorize({ ...options, scopes });
  }

  /** The signed-in user, from Linear's GraphQL API. */
  async getViewer(accessToken: string): Promise<LinearViewer> {
    const res = await this.fetch(`${this.apiUrl}/graphql`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${accessToken}` },
      body: JSON.stringify({ query: "{ viewer { id name displayName email avatarUrl } }" }),
    });
    const data: unknown = await res.json().catch(() => undefined);
    const viewer = isObject(data) && isObject(data.data) ? data.data.viewer : undefined;

    if (!res.ok || !isObject(viewer) || !str(viewer.id)) {
      const errors = isObject(data) && Array.isArray(data.errors) ? data.errors : [];
      const message = errors.map((e: unknown) => (isObject(e) ? str(e.message) : undefined)).find(Boolean);

      throw new OAuth2Error(
        res.status === 401 ? "invalid_token" : "server_error",
        message ?? `HTTP ${res.status}`,
        res.status,
      );
    }

    return viewer as unknown as LinearViewer;
  }
}
