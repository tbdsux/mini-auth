import { type AuthorizeOptions, type AuthorizeResult, type FetchLike, OAuth2Client } from "../client.ts";
import { isObject, OAuth2Error, str } from "../errors.ts";

// GitHub's API rejects requests without a User-Agent, and Cloudflare Workers sends none.
const API_HEADERS = {
  accept: "application/vnd.github+json",
  "x-github-api-version": "2022-11-28",
  "user-agent": "@tbdhdev/auth-oauth",
};

export interface GitHubClientOptions {
  clientId: string;
  clientSecret: string;
  /** Web host for sign-in. Defaults to `https://github.com`; set it for GitHub Enterprise or an emulator. */
  baseUrl?: string;
  /** REST API root. Defaults to `https://api.github.com` (GitHub Enterprise: `https://<host>/api/v3`). */
  apiUrl?: string;
  fetch?: FetchLike;
}

export interface GitHubAuthorizeOptions extends Omit<AuthorizeOptions, "scopes"> {
  /** Defaults to `read:user user:email`. */
  scopes?: string[];
}

/** GitHub's `/user` response plus the email this client resolved. */
export interface GitHubUser {
  id: number;
  login: string;
  name: string | null;
  avatar_url: string;
  html_url: string;
  /** Primary verified email when `user:email` was granted, otherwise the public profile email. */
  email: string | null;
  /** True only for the primary email GitHub has verified. */
  emailVerified: boolean;
  [key: string]: unknown;
}

/**
 * GitHub sign-in for OAuth Apps and GitHub Apps. GitHub has no OpenID Connect, so
 * identity comes from `getUser`, not an id_token.
 */
export class GitHubClient extends OAuth2Client {
  readonly apiUrl: string;
  readonly #clientSecret: string;

  constructor({ baseUrl = "https://github.com", apiUrl = "https://api.github.com", ...options }: GitHubClientOptions) {
    baseUrl = baseUrl.replace(/\/+$/, "");
    apiUrl = apiUrl.replace(/\/+$/, "");
    super({
      ...options,
      authorizationEndpoint: `${baseUrl}/login/oauth/authorize`,
      tokenEndpoint: `${baseUrl}/login/oauth/access_token`,
      // GitHub documents the client credentials as body params.
      authMethod: "client_secret_post",
    });
    this.apiUrl = apiUrl;
    this.#clientSecret = options.clientSecret;
  }

  override authorize({
    scopes = ["read:user", "user:email"],
    ...options
  }: GitHubAuthorizeOptions): Promise<AuthorizeResult> {
    return super.authorize({ ...options, scopes });
  }

  /** Revokes an access token through GitHub's API (GitHub has no RFC 7009 endpoint). */
  override async revoke(accessToken: string): Promise<void> {
    const { clientId } = this.options;
    const res = await this.fetch(`${this.apiUrl}/applications/${encodeURIComponent(clientId)}/token`, {
      method: "DELETE",
      headers: {
        ...API_HEADERS,
        "content-type": "application/json",
        authorization: `Basic ${btoa(`${clientId}:${this.#clientSecret}`)}`,
      },
      body: JSON.stringify({ access_token: accessToken }),
    });

    if (!res.ok) throw await apiError(res);
  }

  /** The signed-in user, with their primary verified email when the `user:email` scope was granted. */
  async getUser(accessToken: string): Promise<GitHubUser> {
    const [user, emails] = await Promise.all([
      this.#api("/user", accessToken),
      // Without `user:email` this fails; fall back to the public profile email.
      this.#api("/user/emails", accessToken).catch(() => undefined),
    ]);

    if (!isObject(user) || typeof user.id !== "number") {
      throw new OAuth2Error("invalid_response", "GitHub /user returned no user");
    }

    const primary = Array.isArray(emails)
      ? emails.filter(isObject).find((e) => e.primary === true && e.verified === true)
      : undefined;

    return {
      ...user,
      email: str(primary?.email) ?? str(user.email) ?? null,
      emailVerified: primary !== undefined,
    } as GitHubUser;
  }

  async #api(path: string, accessToken: string): Promise<unknown> {
    const res = await this.fetch(`${this.apiUrl}${path}`, {
      headers: { ...API_HEADERS, authorization: `Bearer ${accessToken}` },
    });

    if (!res.ok) throw await apiError(res);

    return res.json();
  }
}

async function apiError(res: Response): Promise<OAuth2Error> {
  const data: unknown = await res.json().catch(() => undefined);
  const message = isObject(data) ? str(data.message) : undefined;

  return new OAuth2Error(
    res.status === 401 ? "invalid_token" : "server_error",
    message ?? `HTTP ${res.status}`,
    res.status,
  );
}
