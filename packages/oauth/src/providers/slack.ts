import {
  type AuthorizeOptions,
  type AuthorizeResult,
  type CallbackChecks,
  type FetchLike,
  OAuth2Client,
  type OAuth2Tokens,
} from "../client.ts";
import { isObject, OAuth2Error, str } from "../errors.ts";

export interface SlackClientOptions {
  clientId: string;
  clientSecret: string;
  /** Defaults to `https://slack.com`; set it for an emulator. */
  baseUrl?: string;
  fetch?: FetchLike;
}

export interface SlackAuthorizeOptions extends Omit<AuthorizeOptions, "scopes"> {
  /** Bot token scopes, e.g. `chat:write`. At least one: Slack returns no bot token without them. */
  scopes: string[];
  /** User token scopes, returned as `authedUser.accessToken`. */
  userScopes?: string[];
}

/** An installation: `accessToken` is the bot token. */
export interface SlackTokens extends OAuth2Tokens {
  appId?: string;
  botUserId?: string;
  team?: { id: string; name?: string };
  enterprise?: { id: string; name?: string };
  /** The installing user, with their own token when `userScopes` were requested. */
  authedUser?: { id: string; accessToken?: string; scopes?: string[] };
}

/**
 * "Add to Slack": installs a Slack app into a workspace (OAuth v2) and returns its bot token.
 * For user sign-in only, use Sign in with Slack (OpenID Connect) through `OAuth2Client`
 * with `issuer: "https://slack.com"`.
 */
export class SlackClient extends OAuth2Client {
  readonly baseUrl: string;

  constructor({ baseUrl = "https://slack.com", ...options }: SlackClientOptions) {
    baseUrl = baseUrl.replace(/\/+$/, "");
    super({
      ...options,
      authorizationEndpoint: `${baseUrl}/oauth/v2/authorize`,
      tokenEndpoint: `${baseUrl}/api/oauth.v2.access`,
      authMethod: "client_secret_post",
      scopeSeparator: ",",
    });
    this.baseUrl = baseUrl;
  }

  override authorize({ userScopes, params, ...options }: SlackAuthorizeOptions): Promise<AuthorizeResult> {
    // shortcut: user-token-only installs are unsupported (no top-level access_token); handle `authed_user` if needed.
    if (!options.scopes.length) {
      return Promise.reject(
        new Error("SlackClient needs at least one bot scope; Slack issues no bot token without one"),
      );
    }

    return super.authorize({
      ...options,
      params: { ...(userScopes?.length && { user_scope: userScopes.join(",") }), ...params },
    });
  }

  override async callback(callback: string | URL | URLSearchParams, checks: CallbackChecks): Promise<SlackTokens> {
    const tokens: SlackTokens = await super.callback(callback, checks);
    const { app_id, bot_user_id, team, enterprise, authed_user } = tokens.raw;

    tokens.appId = str(app_id);
    tokens.botUserId = str(bot_user_id);

    if (isObject(team) && str(team.id)) tokens.team = { id: String(team.id), name: str(team.name) };

    if (isObject(enterprise) && str(enterprise.id))
      tokens.enterprise = { id: String(enterprise.id), name: str(enterprise.name) };

    if (isObject(authed_user) && str(authed_user.id)) {
      tokens.authedUser = {
        id: String(authed_user.id),
        accessToken: str(authed_user.access_token),
        scopes: str(authed_user.scope)?.split(","),
      };
    }

    return tokens;
  }

  /** Revokes a bot or user token (`auth.revoke`). */
  override async revoke(token: string): Promise<void> {
    const res = await this.fetch(`${this.baseUrl}/api/auth.revoke`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
    });
    const data: unknown = await res.json().catch(() => undefined);

    // Slack reports failures as `{ ok: false, error }`, usually with HTTP 200.
    if (!res.ok || !isObject(data) || data.ok !== true) {
      throw new OAuth2Error(
        isObject(data) ? (str(data.error) ?? "server_error") : "server_error",
        undefined,
        res.status,
      );
    }
  }
}
