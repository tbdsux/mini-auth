import { base64UrlEncode, randomToken, sha256 } from "@tbdhdev/auth-core";
import { createRemoteJwks, type JwksSource } from "../../jwt/src/index.ts";
import type { DPoP } from "./dpop.ts";
import { isObject, OAuth2Error, str } from "./errors.ts";
import { checkIdToken, type IdTokenClaims, type Jwk } from "./oidc.ts";

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface OAuth2Tokens<Claims extends IdTokenClaims = IdTokenClaims> {
  accessToken: string;
  tokenType: string;
  refreshToken?: string;
  /** When the access token expires, if the server sent `expires_in`. */
  expiresAt?: Date;
  scopes?: string[];
  idToken?: string;
  /** Claims of `idToken`, set only after its signature and claims are verified. */
  idTokenClaims?: Claims;
  /** The full token response, for provider-specific fields. */
  raw: Record<string, unknown>;
}

/** RFC 8414 / OpenID Connect discovery document. */
export interface ServerMetadata {
  issuer: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  revocation_endpoint?: string;
  introspection_endpoint?: string;
  userinfo_endpoint?: string;
  jwks_uri?: string;
  device_authorization_endpoint?: string;
  pushed_authorization_request_endpoint?: string;
  end_session_endpoint?: string;
  [key: string]: unknown;
}

export type ClientAuthMethod = "client_secret_basic" | "client_secret_post" | "none";

export interface OAuth2ClientOptions {
  clientId: string;
  /** A fixed secret, or a function for secrets minted per request (e.g. Apple's signed JWT). */
  clientSecret?: string | (() => string | Promise<string>);
  /** Issuer URL. Any endpoint not set below is discovered from its metadata. */
  issuer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  revocationEndpoint?: string;
  introspectionEndpoint?: string;
  deviceAuthorizationEndpoint?: string;
  pushedAuthorizationRequestEndpoint?: string;
  endSessionEndpoint?: string;
  /** Signing keys for id_tokens. */
  jwksUri?: string;
  /** Accepted id_token `iss` values, or a check for issuers that vary per tenant. Defaults to `[issuer]`. */
  idTokenIssuers?: string[] | ((iss: string, claims: Record<string, unknown>) => boolean);
  /** Joins scopes in requests. Defaults to a space; some providers (Slack, Linear) use commas. */
  scopeSeparator?: string;
  /** Defaults to `client_secret_basic` with a secret, `none` without. */
  authMethod?: ClientAuthMethod;
  /** Binds tokens to a key with DPoP (RFC 9449), so a stolen token is useless without it. See `createDPoP`. */
  dpop?: DPoP;
  fetch?: FetchLike;
}

export interface AuthorizeOptions {
  redirectUri: string;
  scopes?: string[];
  /** Extra query params such as `prompt` or `login_hint`. They cannot override state, PKCE or client params. */
  params?: Record<string, string>;
  /** Send a nonce. Defaults to true when `scopes` include `openid`. */
  nonce?: boolean;
  /**
   * Push the request to the server first (RFC 9126), so the URL carries only `client_id` and a `request_uri`.
   * The push authenticates the client like a token request.
   */
  par?: boolean;
}

export interface AuthorizeResult {
  url: URL;
  /** Store these (e.g. in a session cookie) and pass them to `callback`. */
  state: string;
  codeVerifier: string;
  /** Set when a nonce is sent (by default, when `openid` is requested). */
  nonce?: string;
}

export interface DeviceAuthorization {
  deviceCode: string;
  /** Show this to the user, with `verificationUri`. */
  userCode: string;
  verificationUri: string;
  /** `verificationUri` with the code filled in, e.g. for a QR code. */
  verificationUriComplete?: string;
  expiresAt: Date;
  /** Seconds to wait between polls. */
  interval: number;
}

/** RFC 7662 introspection response. Only `active` is always there. */
export interface TokenIntrospection {
  active: boolean;
  scope?: string;
  client_id?: string;
  sub?: string;
  exp?: number;
  iat?: number;
  iss?: string;
  aud?: string | string[];
  token_type?: string;
  [key: string]: unknown;
}

export interface LogoutUrlOptions {
  /** The id_token from sign-in, so the provider knows who is signing out without asking. */
  idTokenHint?: string;
  /** Where the provider sends the user afterwards; it must be registered there. */
  postLogoutRedirectUri?: string;
  state?: string;
}

export interface CallbackChecks {
  redirectUri: string;
  state: string;
  codeVerifier: string;
  nonce?: string;
}

// A server that hangs must not hang the caller's request handler with it.
const TIMEOUT_MS = 30_000;

const RESERVED_PARAMS = new Set([
  "nonce",
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "scope",
  "code_challenge",
  "code_challenge_method",
  "request_uri",
]);

export class OAuth2Client<Claims extends IdTokenClaims = IdTokenClaims> {
  /** The options without `clientSecret`, which is kept private so logging the client can't leak it. */
  readonly options: Omit<OAuth2ClientOptions, "clientSecret">;
  #clientSecret: OAuth2ClientOptions["clientSecret"];
  #metadata: Promise<ServerMetadata> | undefined;
  #jwks: Promise<JwksSource> | undefined;

  constructor({ clientSecret, ...options }: OAuth2ClientOptions) {
    this.options = options;
    this.#clientSecret = clientSecret;
  }

  /** Fetches and caches the issuer's metadata (RFC 8414, then OpenID Connect discovery). */
  discover(): Promise<ServerMetadata> {
    const { issuer } = this.options;

    if (!issuer) return Promise.reject(new Error("Set `issuer` or every endpoint you use"));

    this.#metadata ??= fetchMetadata(issuer, this.#fetch).catch((error: unknown) => {
      this.#metadata = undefined;
      throw error;
    });

    return this.#metadata;
  }

  /** Builds the authorization URL with a fresh state, PKCE (S256) verifier, and nonce for `openid`. */
  async authorize({
    redirectUri,
    scopes,
    params,
    nonce: sendNonce = scopes?.includes("openid") ?? false,
    par = false,
  }: AuthorizeOptions): Promise<AuthorizeResult> {
    const state = randomToken();
    const codeVerifier = randomToken();
    const nonce = sendNonce ? randomToken() : undefined;
    const query = new URLSearchParams();

    for (const [key, value] of Object.entries(params ?? {})) {
      if (!RESERVED_PARAMS.has(key)) query.set(key, value);
    }

    query.set("response_type", "code");
    query.set("client_id", this.options.clientId);
    query.set("redirect_uri", redirectUri);
    query.set("state", state);

    if (scopes?.length) query.set("scope", this.#scope(scopes)!);

    query.set("code_challenge", await codeChallenge(codeVerifier));
    query.set("code_challenge_method", "S256");

    if (nonce) query.set("nonce", nonce);

    const url = withQuery(await this.#endpoint("authorization_endpoint"), par ? await this.#push(query) : query);

    return { url, state, codeVerifier, nonce };
  }

  /** RFC 9126: sends the authorization request to the server and returns the query that stands for it. */
  async #push(query: URLSearchParams): Promise<URLSearchParams> {
    const data = await this.#post(
      await this.#endpoint("pushed_authorization_request_endpoint"),
      new URLSearchParams(query),
    );
    const requestUri = str(data.request_uri);

    if (!requestUri) throw new OAuth2Error("invalid_response", "Pushed authorization response has no request_uri");

    return new URLSearchParams({ client_id: this.options.clientId, request_uri: requestUri });
  }

  /**
   * Validates the redirect back from the authorization server and exchanges the code for tokens.
   * Pass the callback URL, or the form body for `response_mode=form_post`.
   * Any id_token is verified; one is required when `checks.nonce` is set.
   */
  async callback(callback: string | URL | URLSearchParams, checks: CallbackChecks): Promise<OAuth2Tokens<Claims>> {
    const query = callback instanceof URLSearchParams ? callback : new URL(callback).searchParams;

    // An empty stored value (a missing session cookie) must not match a callback without state, or skip PKCE.
    if (!checks.state || !checks.codeVerifier) {
      throw new OAuth2Error("invalid_state", "No stored state or codeVerifier for this callback");
    }

    if (query.get("state") !== checks.state) {
      throw new OAuth2Error("invalid_state", "State does not match the authorization request");
    }

    if (query.has("error")) throw OAuth2Error.from(Object.fromEntries(query));

    // RFC 9207: reject responses issued by a different server (mix-up attack).
    const iss = query.get("iss");

    if (iss !== null && this.options.issuer && iss !== this.options.issuer) {
      throw new OAuth2Error("invalid_issuer", `Expected issuer ${this.options.issuer}, got ${iss}`);
    }

    // RFC 9207 §2.4: a server that advertises `iss` must send it. Checked when discovery runs anyway.
    if (
      iss === null &&
      this.options.issuer &&
      !this.options.tokenEndpoint &&
      (await this.discover()).authorization_response_iss_parameter_supported === true
    ) {
      throw new OAuth2Error("invalid_issuer", "Callback has no iss, which this server always sends");
    }

    const code = query.get("code");

    if (!code) throw new OAuth2Error("invalid_request", "Callback has no code");

    const tokens = await this.#grant({
      grant_type: "authorization_code",
      code,
      redirect_uri: checks.redirectUri,
      code_verifier: checks.codeVerifier,
    });

    if (tokens.idToken) {
      tokens.idTokenClaims = await this.verifyIdToken(tokens.idToken, { nonce: checks.nonce });
    } else if (checks.nonce) {
      throw new OAuth2Error("invalid_id_token", "openid was requested but no id_token was returned");
    }

    return tokens;
  }

  /** Verifies an OpenID Connect id_token: signature against the issuer's JWKS, iss, aud, azp, exp, iat, nbf and nonce. */
  verifyIdToken(idToken: string, options: { nonce?: string } = {}): Promise<Claims> {
    const { issuer, clientId, idTokenIssuers = issuer ? [issuer] : [] } = this.options;

    // Only an array can be empty: a function's `length` is its parameter count.
    if (Array.isArray(idTokenIssuers) && !idTokenIssuers.length)
      return Promise.reject(new Error("Set `issuer` to verify id_tokens"));

    return checkIdToken(idToken, {
      isIssuer: Array.isArray(idTokenIssuers) ? (iss) => idTokenIssuers.includes(iss) : idTokenIssuers,
      clientId,
      nonce: options.nonce,
      getKeys: (refresh) => this.#keys(refresh),
    }) as Promise<Claims>;
  }

  /** Client credentials grant (RFC 6749 §4.4), for machine-to-machine access. */
  clientCredentials(options: { scopes?: string[] } = {}): Promise<OAuth2Tokens> {
    return this.#grant({ grant_type: "client_credentials", scope: this.#scope(options.scopes) });
  }

  /**
   * Refreshes tokens. Keeps the old refresh token and id_token when the server sends no new ones.
   * A new id_token is verified and must be for the same user and issuer (OpenID Connect Core §12.2).
   */
  async refresh(
    tokens: OAuth2Tokens<Claims> | string,
    options: { scopes?: string[] } = {},
  ): Promise<OAuth2Tokens<Claims>> {
    const old: Partial<OAuth2Tokens<Claims>> = typeof tokens === "string" ? { refreshToken: tokens } : tokens;

    if (!old.refreshToken) throw new Error("No refresh token");

    const next = await this.#grant({
      grant_type: "refresh_token",
      refresh_token: old.refreshToken,
      scope: this.#scope(options.scopes),
    });

    next.refreshToken ??= old.refreshToken;
    // RFC 6749 §5.1: the server may leave `scope` out when it is what was asked for, or unchanged.
    next.scopes ??= options.scopes ?? old.scopes;

    if (next.idToken) {
      next.idTokenClaims = await this.verifyIdToken(next.idToken);

      if (old.idTokenClaims && next.idTokenClaims.sub !== old.idTokenClaims.sub) {
        throw new OAuth2Error("invalid_id_token", "Refreshed id_token is for a different user");
      }

      if (old.idTokenClaims && next.idTokenClaims.iss !== old.idTokenClaims.iss) {
        throw new OAuth2Error("invalid_id_token", "Refreshed id_token is from a different issuer");
      }
    } else {
      next.idToken = old.idToken;
      next.idTokenClaims = old.idTokenClaims;
    }

    return next;
  }

  /** Revokes a token (RFC 7009). */
  async revoke(token: string, tokenTypeHint?: "access_token" | "refresh_token"): Promise<void> {
    const body = new URLSearchParams({ token });

    if (tokenTypeHint) body.set("token_type_hint", tokenTypeHint);

    await this.#post(await this.#endpoint("revocation_endpoint"), body);
  }

  /** Asks the server whether a token is active, and for its claims (RFC 7662). For resource servers. */
  async introspect(token: string, tokenTypeHint?: "access_token" | "refresh_token"): Promise<TokenIntrospection> {
    const body = new URLSearchParams({ token });

    if (tokenTypeHint) body.set("token_type_hint", tokenTypeHint);

    const data = await this.#post(await this.#endpoint("introspection_endpoint"), body);

    if (typeof data.active !== "boolean") throw new OAuth2Error("invalid_response", "Introspection has no `active`");

    return data as TokenIntrospection;
  }

  /** Starts the device authorization grant (RFC 8628), for CLIs and TVs: show the user code, then `pollDeviceToken`. */
  async deviceAuthorization(options: { scopes?: string[] } = {}): Promise<DeviceAuthorization> {
    const body = new URLSearchParams();
    const scope = this.#scope(options.scopes);

    if (scope) body.set("scope", scope);

    const data = await this.#post(await this.#endpoint("device_authorization_endpoint"), body);
    const deviceCode = str(data.device_code);
    const userCode = str(data.user_code);
    // Google sends verification_url.
    const verificationUri = str(data.verification_uri) ?? str(data.verification_url);
    const expiresIn = Number(data.expires_in);

    if (!deviceCode || !userCode || !verificationUri || !(expiresIn > 0)) {
      throw new OAuth2Error("invalid_response", "Device authorization response is missing a required field");
    }

    return {
      deviceCode,
      userCode,
      verificationUri,
      verificationUriComplete: str(data.verification_uri_complete),
      expiresAt: new Date(Date.now() + expiresIn * 1000),
      interval: Number(data.interval) > 0 ? Number(data.interval) : 5,
    };
  }

  /**
   * Polls until the user approves the device (RFC 8628 §3.4), waiting `interval` seconds between polls and 5 more
   * after each `slow_down`. Throws `access_denied` or `expired_token` as an OAuth2Error, or `signal`'s reason.
   * Any id_token is verified.
   */
  async pollDeviceToken(
    authorization: DeviceAuthorization,
    options: { signal?: AbortSignal } = {},
  ): Promise<OAuth2Tokens<Claims>> {
    let { interval } = authorization;

    for (;;) {
      await sleep(interval * 1000, options.signal);

      if (Date.now() >= authorization.expiresAt.getTime()) {
        throw new OAuth2Error("expired_token", "The device code expired before the user answered");
      }

      try {
        const tokens = await this.#grant(
          { grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: authorization.deviceCode },
          options.signal,
        );

        if (tokens.idToken) tokens.idTokenClaims = await this.verifyIdToken(tokens.idToken);

        return tokens;
      } catch (error) {
        if (!(error instanceof OAuth2Error)) throw error;

        if (error.code === "slow_down") interval += 5;
        else if (error.code !== "authorization_pending") throw error;
      }
    }
  }

  /**
   * The provider's logout URL (OpenID Connect RP-Initiated Logout). End your own session, then redirect the user
   * here to end theirs at the provider too.
   */
  async logoutUrl(options: LogoutUrlOptions = {}): Promise<URL> {
    const query = new URLSearchParams({ client_id: this.options.clientId });
    const params = {
      id_token_hint: options.idTokenHint,
      post_logout_redirect_uri: options.postLogoutRedirectUri,
      state: options.state,
    };

    for (const [key, value] of Object.entries(params)) if (value) query.set(key, value);

    return withQuery(await this.#endpoint("end_session_endpoint"), query);
  }

  /** Fetches for provider APIs: uses the configured `fetch`, requires https, refuses redirects and times out. */
  protected fetch(url: string, init: RequestInit = {}): Promise<Response> {
    return fetchNoRedirect(this.#fetch, url, init);
  }

  get #fetch(): FetchLike {
    return this.options.fetch ?? ((input, init) => fetch(input, init));
  }

  #scope(scopes: string[] | undefined): string | undefined {
    return scopes?.join(this.options.scopeSeparator ?? " ");
  }

  #keys(refresh: boolean): Promise<Jwk[]> {
    // @tbdhdev/auth-jwt caches the keys for 10 minutes and keeps working keys through a failed refetch.
    this.#jwks ??= this.#endpoint("jwks_uri")
      .then((url) => createRemoteJwks(url, { fetch: this.#fetch }))
      .catch((error: unknown) => {
        this.#jwks = undefined;
        throw error;
      });

    return this.#jwks.then((jwks) => jwks(refresh));
  }

  async #endpoint(
    name:
      | "authorization_endpoint"
      | "token_endpoint"
      | "revocation_endpoint"
      | "introspection_endpoint"
      | "device_authorization_endpoint"
      | "pushed_authorization_request_endpoint"
      | "end_session_endpoint"
      | "jwks_uri",
  ): Promise<string> {
    const configured = {
      authorization_endpoint: this.options.authorizationEndpoint,
      token_endpoint: this.options.tokenEndpoint,
      revocation_endpoint: this.options.revocationEndpoint,
      introspection_endpoint: this.options.introspectionEndpoint,
      device_authorization_endpoint: this.options.deviceAuthorizationEndpoint,
      pushed_authorization_request_endpoint: this.options.pushedAuthorizationRequestEndpoint,
      end_session_endpoint: this.options.endSessionEndpoint,
      jwks_uri: this.options.jwksUri,
    }[name];

    if (configured) return configured;

    const url = (await this.discover())[name];

    if (typeof url !== "string") throw new Error(`Server metadata has no ${name}`);

    return url;
  }

  async #grant(params: Record<string, string | undefined>, signal?: AbortSignal): Promise<OAuth2Tokens<Claims>> {
    const body = new URLSearchParams();

    for (const [key, value] of Object.entries(params)) if (value) body.set(key, value);

    return parseTokens(await this.#post(await this.#endpoint("token_endpoint"), body, signal));
  }

  async #post(url: string, body: URLSearchParams, signal?: AbortSignal): Promise<Record<string, unknown>> {
    const { clientId } = this.options;
    const clientSecret = typeof this.#clientSecret === "function" ? await this.#clientSecret() : this.#clientSecret;
    const method = this.options.authMethod ?? (clientSecret ? "client_secret_basic" : "none");
    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    };

    if (method !== "none" && !clientSecret) throw new Error(`${method} requires clientSecret`);

    if (method === "client_secret_basic") {
      headers.authorization = `Basic ${btoa(`${formEncode(clientId)}:${formEncode(clientSecret!)}`)}`;
    } else {
      body.set("client_id", clientId);

      if (method === "client_secret_post") body.set("client_secret", clientSecret!);
    }

    const { dpop } = this.options;

    const send = async () => {
      if (dpop) headers.dpop = await dpop.proof("POST", url);

      const res = await fetchNoRedirect(this.#fetch, url, { method: "POST", headers, body, signal });

      dpop?.saveNonce(url, res);

      return { res, data: await readJson(res) };
    };

    let { res, data } = await send();

    // RFC 9449 §8: the server wants a nonce in the proof; retry once with the one it just sent.
    if (dpop && isObject(data) && data.error === "use_dpop_nonce") ({ res, data } = await send());

    if (!res.ok) throw OAuth2Error.from(data, res.status);

    if (!isObject(data)) throw new OAuth2Error("invalid_response", `Expected a JSON object from ${url}`, res.status);

    return data;
  }
}

/** Parses an endpoint, which must be https (plain http is for local emulators). */
function parseEndpoint(endpoint: string): URL {
  const url = new URL(endpoint);
  const { protocol, hostname } = url;

  if (protocol !== "https:" && !(protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(hostname))) {
    throw new Error(`${endpoint} must use https`);
  }

  return url;
}

/**
 * Fetches over https only and without following redirects: either could send credentials or trust to another host.
 * Uses `manual` and rejects 3xx, since edge runtimes (Cloudflare Workers) don't support `redirect: "error"`.
 */
async function fetchNoRedirect(fetchFn: FetchLike, url: string, init: RequestInit): Promise<Response> {
  parseEndpoint(url);

  const timeout = AbortSignal.timeout(TIMEOUT_MS);
  const signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
  const res = await fetchFn(url, { ...init, signal, redirect: "manual" });

  // Browsers and Deno hide a manual redirect as an opaque response with status 0.
  if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
    // Free the connection: an unread body keeps it open in Node and Workers.
    await res.body?.cancel();

    throw new OAuth2Error("invalid_response", `${url} redirected; OAuth endpoints must not redirect`, res.status);
  }

  return res;
}

async function fetchMetadata(issuer: string, fetchFn: FetchLike): Promise<ServerMetadata> {
  const { origin, pathname } = new URL(issuer);
  const path = pathname.replace(/\/$/, "");
  const candidates = [
    `${origin}/.well-known/oauth-authorization-server${path}`, // RFC 8414 inserts before the path
    `${origin}${path}/.well-known/openid-configuration`, // OIDC appends after it
  ];

  for (const url of candidates) {
    // A server that redirects the RFC 8414 path may still serve the OIDC one, so try the next.
    const res = await fetchNoRedirect(fetchFn, url, { headers: { accept: "application/json" } }).catch(
      (error: unknown) => {
        if (error instanceof OAuth2Error) return undefined;

        throw error;
      },
    );

    if (!res?.ok) {
      await res?.body?.cancel();

      continue;
    }

    const metadata = await readJson(res);

    if (!isObject(metadata)) continue;

    // RFC 8414 §3.3: the document must name the issuer we asked about.
    if (metadata.issuer !== issuer) {
      throw new Error(`Metadata at ${url} is for issuer ${String(metadata.issuer)}, not ${issuer}`);
    }

    return metadata as ServerMetadata;
  }

  throw new Error(`No authorization server metadata found for ${issuer}`);
}

function parseTokens<Claims extends IdTokenClaims>(data: Record<string, unknown>): OAuth2Tokens<Claims> {
  // Some providers (GitHub) send token errors with HTTP 200.
  if (str(data.error)) throw OAuth2Error.from(data);

  const accessToken = str(data.access_token);

  if (!accessToken) throw new OAuth2Error("invalid_response", "Token response has no access_token");

  const expiresIn = Number(data.expires_in);
  const scope = data.scope;

  return {
    accessToken,
    tokenType: str(data.token_type) ?? "Bearer",
    refreshToken: str(data.refresh_token),
    expiresAt: expiresIn > 0 ? new Date(Date.now() + expiresIn * 1000) : undefined,
    // Spec says space-delimited string; some providers send an array, GitHub and Slack use commas.
    scopes: Array.isArray(scope)
      ? scope.filter((s) => typeof s === "string")
      : str(scope)
          ?.split(/[\s,]+/)
          .filter(Boolean),
    idToken: str(data.id_token),
    raw: data,
  };
}

/** Appends params to an endpoint, keeping its existing query text as-is (some providers sign it). */
function withQuery(endpoint: string, params: URLSearchParams): URL {
  const url = parseEndpoint(endpoint);
  const kept = url.search
    .slice(1)
    .split("&")
    .filter((pair) => pair && !params.has(new URLSearchParams(`&${pair}`).keys().next().value ?? ""));

  url.search = `?${[...kept, params.toString()].join("&")}`;

  return url;
}

async function readJson(res: Response): Promise<unknown> {
  const text = await res.text();

  if (!text) return {};

  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Resolves after `ms`, or rejects with `signal`'s reason once it aborts. */
function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();

    const abort = () => {
      clearTimeout(timer);
      reject(signal!.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", abort);
      resolve();
    }, ms);

    signal?.addEventListener("abort", abort, { once: true });
  });
}

async function codeChallenge(verifier: string): Promise<string> {
  return base64UrlEncode(await sha256(verifier));
}

/** RFC 6749 §2.3.1: client id and secret are form-encoded before Basic auth. */
function formEncode(value: string): string {
  return new URLSearchParams({ v: value }).toString().slice(2);
}
