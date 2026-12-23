import { base64UrlEncode, isObject, randomToken, sha256, timingSafeEqual } from "@tbdhdev/auth-core";
import { checkDpop } from "./dpop.ts";
import { algOf, type ImportedKey, importKeys, type SigningJwk, signJwt, verifyJwt } from "./jwt.ts";

type Awaitable<T> = T | Promise<T>;

export type ClientAuthMethod = "client_secret_basic" | "client_secret_post" | "none";

export interface Client {
  clientId: string;
  /** Omit for public clients (SPAs, mobile apps), which authenticate with PKCE alone. */
  clientSecret?: string;
  /**
   * Instead of `clientSecret`: its SHA-256, unpadded base64url, so a leaked store does not leak usable secrets.
   * The secret must be long and random (32 bytes, say), as SHA-256 is fast to guess against.
   */
  clientSecretHash?: string;
  /** Exact-match allow list; no wildcards or prefix matching. */
  redirectUris: string[];
  /** Defaults to `client_secret_basic` with a secret, `none` without. */
  tokenEndpointAuthMethod?: ClientAuthMethod;
  /**
   * Scopes this client may get with the client_credentials grant (machine-to-machine, RFC 6749 §4.4).
   * Omit to refuse the grant. Needs a confidential client; `openid` is never granted, as there is no user.
   */
  clientCredentialsScopes?: string[];
  /**
   * Allows the device authorization grant (RFC 8628), for CLIs and TVs. Off by default: anyone can start a
   * device flow with this client_id and trick a user into approving it.
   */
  deviceAuthorization?: boolean;
  /** Where `/logout` may send the user afterwards (`post_logout_redirect_uri`). Exact match, like `redirectUris`. */
  postLogoutRedirectUris?: string[];
}

/** What a user granted a client: stored behind refresh tokens, and the base of an authorization code. */
export interface Grant {
  clientId: string;
  sub: string;
  scopes: string[];
  /** When the user logged in, in seconds since the epoch. */
  authTime: number;
  /** Seconds since the epoch; storage may drop the record after this. */
  expiresAt: number;
  /** Thumbprint of the DPoP key a public client's refresh token is bound to (RFC 9449 §5). */
  jkt?: string;
}

export interface AuthorizationCode extends Grant {
  redirectUri: string;
  codeChallenge: string;
  nonce?: string;
}

/** A device authorization request (RFC 8628), stored under a hash of its user code. */
export interface DeviceCode {
  clientId: string;
  scopes: string[];
  /** SHA-256 of the device_code, which only the device holds. */
  deviceCodeHash: string;
  /** `pending` until the user approves or denies it on your verification page. */
  status: "pending" | "approved" | "denied";
  /** The user who approved it, and when they logged in. */
  sub?: string;
  authTime?: number;
  expiresAt: number;
}

/** A pushed authorization request (RFC 9126), stored under a hash of its request_uri. */
export interface PushedRequest {
  clientId: string;
  /** The authorization request's parameters, form-encoded. */
  params: string;
  expiresAt: number;
}

/**
 * Persistence for clients, codes and refresh tokens. Codes and refresh tokens are keyed by `id`,
 * a SHA-256 hash of the token, so a leaked store does not leak usable tokens.
 */
export interface ProviderStore {
  getClient(clientId: string): Awaitable<Client | undefined>;
  saveCode(id: string, code: AuthorizationCode): Awaitable<void>;
  /** Returns and deletes the code in one atomic step, so a code is redeemed at most once. */
  takeCode(id: string): Awaitable<AuthorizationCode | undefined>;
  saveRefreshToken(id: string, grant: Grant): Awaitable<void>;
  /** Returns and deletes the refresh token in one atomic step: refresh tokens rotate on every use. */
  takeRefreshToken(id: string): Awaitable<Grant | undefined>;
  /** Device flow only (with `deviceVerificationUri`): creates or overwrites the record. */
  saveDeviceCode?(id: string, code: DeviceCode): Awaitable<void>;
  getDeviceCode?(id: string): Awaitable<DeviceCode | undefined>;
  /** Returns and deletes in one atomic step, so an approved device code is redeemed at most once. */
  takeDeviceCode?(id: string): Awaitable<DeviceCode | undefined>;
  /** Pushed authorization requests: `/par` is served when both are set. */
  savePushedRequest?(id: string, request: PushedRequest): Awaitable<void>;
  getPushedRequest?(id: string): Awaitable<PushedRequest | undefined>;
  /** Called once a pushed request has led to a code, so its request_uri works once (RFC 9126 §4). */
  deletePushedRequest?(id: string): Awaitable<void>;
}

export interface User {
  sub: string;
  /** When the user logged in, in seconds since the epoch. Defaults to now. */
  authTime?: number;
}

export interface LogoutContext {
  /** The client that sent the user, from `client_id` or the `id_token_hint`. */
  client?: Client;
  /** The user named by a verified `id_token_hint`. */
  sub?: string;
  /** The registered `post_logout_redirect_uri`, with `state` added. Unset when none was sent. */
  redirectUri?: string;
}

export interface OidcProviderOptions {
  /** Issuer URL, e.g. `https://id.example.com`. Endpoints are served under its path. */
  issuer: string;
  /** Private JWKs (ES256 or RS256), each with a `kid`. The first signs; all are published, for rotation. */
  keys: SigningJwk[];
  store: ProviderStore;
  /**
   * Called on `/authorize` once the client and redirect_uri are valid. Return the logged-in user,
   * or a Response (e.g. a redirect to your login page that comes back to this same URL).
   * `params` is the whole authorization request, such as `prompt` or `login_hint`: a pushed one is not in the URL.
   */
  authenticate: (
    request: Request,
    context: { client: Client; scopes: string[]; params: URLSearchParams },
  ) => Awaitable<User | Response>;
  /** Claims for the id_token and `/userinfo`, such as `email` or `name`, for the granted scopes. */
  claims?: (sub: string, scopes: string[]) => Awaitable<Record<string, unknown>>;
  /** Defaults to `openid`, `profile`, `email` and `offline_access`. Requests for other scopes fail with `invalid_scope`. */
  scopes?: string[];
  /** Access and id_token lifetime in seconds. Defaults to 3600. */
  accessTokenTtl?: number;
  /** Refresh token lifetime in seconds, renewed on each use. Defaults to 30 days. */
  refreshTokenTtl?: number;
  /**
   * Your page where users type device codes, e.g. `https://id.example.com/device`. Setting it enables the
   * device authorization grant (RFC 8628); the store then needs `saveDeviceCode`, `getDeviceCode` and `takeDeviceCode`.
   */
  deviceVerificationUri?: string;
  /**
   * Enables `/logout` (OpenID Connect RP-Initiated Logout). End the user's session and return the response,
   * usually a redirect to `redirectUri` when it is set. Without a `sub` that matches the signed-in user,
   * ask the user to confirm first, or any site can sign them out.
   */
  logout?: (request: Request, context: LogoutContext) => Awaitable<Response>;
}

type DeviceStore = Required<Pick<ProviderStore, "saveDeviceCode" | "getDeviceCode" | "takeDeviceCode">>;

/** Why an authorization request was refused, and whether the error may go back to its redirect_uri. */
interface Refusal {
  error: string;
  description: string;
  canRedirect: boolean;
}

const CODE_TTL = 60;

const DEVICE_CODE_TTL = 600;

/** Seconds a device waits between polls (RFC 8628 §3.2). */
const DEVICE_POLL_INTERVAL = 5;

// Long enough to pass through the login page on the way.
const PUSHED_REQUEST_TTL = 600;

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

// RFC 8628 §6.1: no vowels, so no words, and nothing that looks alike; 20^8 codes.
const USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";

const AUTH_METHODS: ClientAuthMethod[] = ["client_secret_basic", "client_secret_post", "none"];

export class OidcProvider {
  readonly options: OidcProviderOptions;
  #keys: Promise<ImportedKey[]> | undefined;

  constructor(options: OidcProviderOptions) {
    if (!options.keys.length) throw new Error("At least one signing key is required");

    options.keys.forEach(algOf);
    this.options = { ...options, issuer: options.issuer.replace(/\/$/, "") };

    if (options.deviceVerificationUri) this.#deviceStore();
  }

  /** Routes a request to the endpoint under the issuer's path, or returns 404. */
  async handle(request: Request): Promise<Response> {
    const base = new URL(this.options.issuer).pathname.replace(/\/$/, "");
    const path = new URL(request.url).pathname;
    const route = path.startsWith(`${base}/`) ? path.slice(base.length) : "";
    const { method } = request;
    const { deviceVerificationUri, logout } = this.options;

    if (route === "/.well-known/openid-configuration" && method === "GET") return Response.json(this.metadata());

    if (route === "/jwks" && method === "GET") {
      return Response.json({ keys: (await this.#importedKeys()).map((key) => key.publicJwk) });
    }

    if (route === "/authorize" && (method === "GET" || method === "POST")) return this.#authorize(request);

    if (route === "/par" && method === "POST" && this.#par) return this.#pushAuthorization(request);

    if (route === "/token" && method === "POST") return this.#token(request);

    if (route === "/device_authorization" && method === "POST" && deviceVerificationUri) {
      return this.#deviceAuthorization(request);
    }

    if (route === "/revoke" && method === "POST") return this.#revoke(request);

    if (route === "/introspect" && method === "POST") return this.#introspect(request);

    if (route === "/userinfo" && (method === "GET" || method === "POST")) return this.#userinfo(request);

    if (route === "/logout" && (method === "GET" || method === "POST") && logout) return this.#logout(request);

    return new Response("Not found", { status: 404 });
  }

  /** The OpenID Connect discovery document. */
  metadata(): Record<string, unknown> {
    const { issuer, deviceVerificationUri, logout } = this.options;
    const confidential = AUTH_METHODS.filter((method) => method !== "none");

    return {
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      revocation_endpoint: `${issuer}/revoke`,
      introspection_endpoint: `${issuer}/introspect`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/jwks`,
      ...(this.#par && { pushed_authorization_request_endpoint: `${issuer}/par` }),
      ...(deviceVerificationUri && { device_authorization_endpoint: `${issuer}/device_authorization` }),
      ...(logout && { end_session_endpoint: `${issuer}/logout` }),
      scopes_supported: this.#scopes,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: [
        "authorization_code",
        "refresh_token",
        "client_credentials",
        ...(deviceVerificationUri ? [DEVICE_GRANT] : []),
      ],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: [...new Set(this.options.keys.map(algOf))],
      token_endpoint_auth_methods_supported: AUTH_METHODS,
      revocation_endpoint_auth_methods_supported: AUTH_METHODS,
      introspection_endpoint_auth_methods_supported: confidential,
      code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true,
      dpop_signing_alg_values_supported: ["ES256", "RS256"],
    };
  }

  /**
   * Verifies an access token sent to your own API in the `Authorization` header: `Bearer`, or `DPoP` with a proof
   * from the token's key (RFC 9449 §7). Checks the signature, issuer and expiry. Returns the claims, or undefined.
   */
  async verifyAccessToken(request: Request): Promise<Record<string, unknown> | undefined> {
    const [, scheme = "", token] = request.headers.get("authorization")?.match(/^(Bearer|DPoP) +(\S+)$/i) ?? [];

    if (!token) return undefined;

    const claims = await verifyJwt(await this.#importedKeys(), token, "at+jwt");

    if (!claims || claims.iss !== this.options.issuer || !(Number(claims.exp) > seconds())) return undefined;

    const jkt = isObject(claims.cnf) ? claims.cnf.jkt : undefined;

    // A bound token only counts with a proof from its key, and an unbound one only as Bearer.
    if (jkt === undefined) return scheme.toLowerCase() === "bearer" ? claims : undefined;

    return scheme.toLowerCase() === "dpop" && (await checkDpop(request, token))?.jkt === jkt ? claims : undefined;
  }

  /**
   * The pending device request for a user code typed on your verification page (any case, with or without the
   * dash), or undefined when it is unknown, expired or already answered. Show its client and scopes, then call
   * `approveDevice` or `denyDevice`.
   */
  async deviceRequest(userCode: string): Promise<{ client: Client; scopes: string[] } | undefined> {
    const record = await this.#pendingDevice(await userCodeId(userCode));

    if (!record) return undefined;

    const client = await this.options.store.getClient(record.clientId);

    return client && { client, scopes: record.scopes };
  }

  /** Approves a device request as the signed-in user. False when the code is unknown, expired or already answered. */
  approveDevice(userCode: string, user: User): Promise<boolean> {
    return this.#answerDevice(userCode, { status: "approved", sub: user.sub, authTime: user.authTime ?? seconds() });
  }

  /** Denies a device request: the device gets `access_denied`. False when the code is unknown, expired or answered. */
  denyDevice(userCode: string): Promise<boolean> {
    return this.#answerDevice(userCode, { status: "denied" });
  }

  get #scopes(): string[] {
    // offline_access is accepted so clients that ask for it work; refresh tokens are issued either way.
    return this.options.scopes ?? ["openid", "profile", "email", "offline_access"];
  }

  get #par(): boolean {
    const { store } = this.options;

    return !!store.savePushedRequest && !!store.getPushedRequest;
  }

  #importedKeys(): Promise<ImportedKey[]> {
    this.#keys ??= importKeys(this.options.keys);

    return this.#keys;
  }

  /** The store's device code methods; throws when the device flow is not set up. */
  #deviceStore(): DeviceStore {
    const { store, deviceVerificationUri } = this.options;

    if (!deviceVerificationUri || !store.saveDeviceCode || !store.getDeviceCode || !store.takeDeviceCode) {
      throw new Error(
        "The device flow needs `deviceVerificationUri` and the store's saveDeviceCode, getDeviceCode and takeDeviceCode",
      );
    }

    return store as DeviceStore;
  }

  async #authorize(request: Request): Promise<Response> {
    let params =
      request.method === "POST" ? new URLSearchParams(await request.clone().text()) : new URL(request.url).searchParams;
    const requestUri = params.get("request_uri");

    // RFC 9126 §4: a pushed request replaces the query, and client_id must name the client that pushed it.
    if (requestUri !== null) {
      const pushed = await this.options.store.getPushedRequest?.(await hash(requestUri));

      if (!pushed || pushed.clientId !== params.get("client_id") || pushed.expiresAt <= seconds()) {
        return oauthError("invalid_request_uri", "request_uri is unknown, expired, or for another client");
      }

      params = new URLSearchParams(pushed.params);
    }

    const checked = await this.#checkAuthorization(params);
    const state = params.get("state");
    const { issuer } = this.options;

    if ("error" in checked) {
      const { error, description, canRedirect } = checked;

      // RFC 6749 §4.1.2.1: with an unknown client or redirect_uri, tell the user instead of redirecting.
      if (!canRedirect) return oauthError(error, description);

      return redirect(params.get("redirect_uri")!, { error, error_description: description, state, iss: issuer });
    }

    const { client, redirectUri, scopes, codeChallenge } = checked;
    const user = await this.options.authenticate(request, { client, scopes, params });

    if (user instanceof Response) return user;

    const code = randomToken();
    const now = seconds();

    await this.options.store.saveCode(await hash(code), {
      clientId: client.clientId,
      sub: user.sub,
      scopes,
      authTime: user.authTime ?? now,
      expiresAt: now + CODE_TTL,
      redirectUri,
      codeChallenge,
      // RFC 6749 §3.1: a parameter sent without a value counts as left out.
      nonce: params.get("nonce") || undefined,
    });

    // Only now: the browser may have come here before, on its way to the login page.
    if (requestUri !== null) await this.options.store.deletePushedRequest?.(await hash(requestUri));

    return redirect(redirectUri, { code, state, iss: issuer });
  }

  /** Checks an authorization request's client, redirect_uri, response_type, scope and PKCE. */
  async #checkAuthorization(
    params: URLSearchParams,
  ): Promise<{ client: Client; redirectUri: string; scopes: string[]; codeChallenge: string } | Refusal> {
    const clientId = params.get("client_id");
    const redirectUri = params.get("redirect_uri") ?? "";
    const client = clientId ? await this.options.store.getClient(clientId) : undefined;

    if (!client) return { error: "invalid_request", description: "Unknown client_id", canRedirect: false };

    if (!client.redirectUris.includes(redirectUri)) {
      return {
        error: "invalid_request",
        description: "redirect_uri is not registered for this client",
        canRedirect: false,
      };
    }

    if (params.get("response_type") !== "code") {
      return {
        error: "unsupported_response_type",
        description: "Only response_type=code is supported",
        canRedirect: true,
      };
    }

    const scopes = parseScope(params.get("scope"));
    const unknown = scopes.filter((scope) => !this.#scopes.includes(scope));

    if (unknown.length) {
      return { error: "invalid_scope", description: `Unsupported scope: ${unknown.join(" ")}`, canRedirect: true };
    }

    const codeChallenge = params.get("code_challenge") ?? "";

    if (params.get("code_challenge_method") !== "S256" || !/^[\w-]{43}$/.test(codeChallenge)) {
      return {
        error: "invalid_request",
        description: "PKCE with code_challenge_method=S256 is required",
        canRedirect: true,
      };
    }

    return { client, redirectUri, scopes, codeChallenge };
  }

  /** RFC 9126: stores a client-authenticated authorization request and returns the request_uri that stands for it. */
  async #pushAuthorization(request: Request): Promise<Response> {
    const body = new URLSearchParams(await request.text());
    const client = await this.#authenticateClient(request, body);

    if (client instanceof Response) return client;

    // The secret authenticated this request; it is not part of the authorization request to store.
    body.delete("client_secret");
    body.set("client_id", client.clientId);

    if (body.has("request_uri")) return oauthError("invalid_request", "A pushed request cannot use request_uri");

    const checked = await this.#checkAuthorization(body);

    if ("error" in checked) return oauthError(checked.error, checked.description);

    const requestUri = `urn:ietf:params:oauth:request_uri:${randomToken()}`;

    await this.options.store.savePushedRequest!(await hash(requestUri), {
      clientId: client.clientId,
      params: body.toString(),
      expiresAt: seconds() + PUSHED_REQUEST_TTL,
    });

    return Response.json(
      { request_uri: requestUri, expires_in: PUSHED_REQUEST_TTL },
      { status: 201, headers: { "cache-control": "no-store" } },
    );
  }

  /** RFC 8628 §3.1: starts a device flow and returns the codes for the device to show and poll with. */
  async #deviceAuthorization(request: Request): Promise<Response> {
    const body = new URLSearchParams(await request.text());
    const client = await this.#authenticateClient(request, body);

    if (client instanceof Response) return client;

    if (!client.deviceAuthorization) {
      return oauthError("unauthorized_client", "This client may not use the device authorization grant");
    }

    const scopes = parseScope(body.get("scope"));
    const unknown = scopes.filter((scope) => !this.#scopes.includes(scope));

    if (unknown.length) return oauthError("invalid_scope", `Unsupported scope: ${unknown.join(" ")}`);

    const userCode = generateUserCode();
    // The device code starts with its user code, so one record, stored under the user code, serves both sides.
    const deviceCode = `${userCode}.${randomToken()}`;
    const shown = `${userCode.slice(0, 4)}-${userCode.slice(4)}`;
    const verificationUri = this.options.deviceVerificationUri!;
    const complete = new URL(verificationUri);

    complete.searchParams.set("user_code", shown);

    await this.#deviceStore().saveDeviceCode(await hash(userCode), {
      clientId: client.clientId,
      scopes,
      deviceCodeHash: await hash(deviceCode),
      status: "pending",
      expiresAt: seconds() + DEVICE_CODE_TTL,
    });

    return Response.json(
      {
        device_code: deviceCode,
        user_code: shown,
        verification_uri: verificationUri,
        verification_uri_complete: complete.href,
        expires_in: DEVICE_CODE_TTL,
        interval: DEVICE_POLL_INTERVAL,
      },
      { headers: { "cache-control": "no-store" } },
    );
  }

  async #pendingDevice(id: string): Promise<DeviceCode | undefined> {
    const record = await this.#deviceStore().getDeviceCode(id);

    return record?.status === "pending" && record.expiresAt > seconds() ? record : undefined;
  }

  async #answerDevice(userCode: string, answer: Pick<DeviceCode, "status" | "sub" | "authTime">): Promise<boolean> {
    const id = await userCodeId(userCode);
    const record = await this.#pendingDevice(id);

    if (!record) return false;

    await this.#deviceStore().saveDeviceCode(id, { ...record, ...answer });

    return true;
  }

  async #token(request: Request): Promise<Response> {
    const body = new URLSearchParams(await request.text());
    const client = await this.#authenticateClient(request, body);

    if (client instanceof Response) return client;

    // RFC 9449: a valid proof binds the new access token, and a public client's refresh token, to its key.
    const dpop = await checkDpop(request);

    if (!dpop) return oauthError("invalid_dpop_proof", "The DPoP proof is malformed, stale, or does not verify");

    const refreshJkt = authMethodOf(client) === "none" ? dpop.jkt : undefined;
    const grantType = body.get("grant_type");

    if (grantType === "authorization_code") {
      const code = await this.options.store.takeCode(await hash(body.get("code") ?? ""));
      const verifier = body.get("code_verifier") ?? "";

      if (
        !code ||
        code.clientId !== client.clientId ||
        code.expiresAt <= seconds() ||
        code.redirectUri !== body.get("redirect_uri") ||
        !/^[\w.~-]{43,128}$/.test(verifier) ||
        base64UrlEncode(await sha256(verifier)) !== code.codeChallenge
      ) {
        return oauthError("invalid_grant", "The code is invalid, expired, used, or for another client or redirect_uri");
      }

      return this.#issueTokens({ ...code, jkt: refreshJkt }, code.scopes, dpop.jkt, code.nonce);
    }

    if (grantType === "refresh_token") {
      const id = await hash(body.get("refresh_token") ?? "");
      const grant = await this.options.store.takeRefreshToken(id);

      if (!grant || grant.clientId !== client.clientId || grant.expiresAt <= seconds()) {
        return oauthError("invalid_grant", "The refresh token is invalid, expired, used, or for another client");
      }

      // RFC 6749 §6: a refresh may narrow the scopes, never widen them.
      const requested = parseScope(body.get("scope"));
      const widened = requested.some((scope) => !grant.scopes.includes(scope));
      const wrongKey = grant.jkt !== undefined && grant.jkt !== dpop.jkt;

      if (widened || wrongKey) {
        // The token was already taken; put it back so a bad request does not log the user out.
        await this.options.store.saveRefreshToken(id, grant);

        return widened
          ? oauthError("invalid_scope", "Requested scopes exceed the original grant")
          : oauthError("invalid_grant", "The refresh token is bound to another DPoP key");
      }

      try {
        // An absent or empty scope keeps the original grant.
        return await this.#issueTokens(
          { ...grant, jkt: refreshJkt },
          requested.length ? requested : grant.scopes,
          dpop.jkt,
        );
      } catch (error) {
        // The token was already taken; put it back so a failing `claims` hook or store does not log the user out.
        await this.options.store.saveRefreshToken(id, grant);

        throw error;
      }
    }

    if (grantType === "client_credentials") {
      const allowed = client.clientCredentialsScopes;

      // RFC 6749 §4.4: confidential clients only, and only those registered for it.
      if (!allowed || authMethodOf(client) === "none") {
        return oauthError("unauthorized_client", "This client may not use the client_credentials grant");
      }

      const requested = parseScope(body.get("scope"));
      const scopes = requested.length ? requested : allowed;

      // No user, so no openid: it would mint an id_token and open /userinfo with the client as the user.
      if (scopes.includes("openid") || scopes.some((scope) => !allowed.includes(scope))) {
        return oauthError("invalid_scope", "Requested scopes exceed what this client may get");
      }

      // RFC 9068 §2.2: the client is the subject. RFC 6749 §4.4.3: no refresh token.
      const tokens = await this.#accessToken(client.clientId, client.clientId, scopes.join(" "), seconds(), dpop.jkt);

      return Response.json(tokens, { headers: { "cache-control": "no-store" } });
    }

    if (grantType === DEVICE_GRANT && this.options.deviceVerificationUri) {
      const deviceCode = body.get("device_code") ?? "";
      const id = await hash(deviceCode.split(".")[0]!);
      const devices = this.#deviceStore();
      const record = await devices.getDeviceCode(id);
      const invalid = () => oauthError("invalid_grant", "The device code is invalid, used, or for another client");

      if (!record || record.clientId !== client.clientId || record.deviceCodeHash !== (await hash(deviceCode))) {
        return invalid();
      }

      if (record.expiresAt <= seconds()) return oauthError("expired_token", "The device code expired");

      if (record.status === "pending") return oauthError("authorization_pending", "The user has not answered yet");

      // Answered: take it, so the code is redeemed at most once.
      const answered = await devices.takeDeviceCode(id);

      if (answered?.deviceCodeHash !== record.deviceCodeHash) return invalid();

      if (answered.status !== "approved") return oauthError("access_denied", "The user denied the request");

      const { scopes, authTime = seconds(), expiresAt } = answered;
      const grant = { clientId: client.clientId, sub: answered.sub!, scopes, authTime, expiresAt, jkt: refreshJkt };

      return this.#issueTokens(grant, scopes, dpop.jkt);
    }

    return oauthError("unsupported_grant_type", `Supported grant types: ${this.metadata().grant_types_supported}`);
  }

  /** RFC 7009. Deletes refresh tokens; access tokens are stateless JWTs, so they cannot be revoked. */
  async #revoke(request: Request): Promise<Response> {
    const body = new URLSearchParams(await request.text());
    const client = await this.#authenticateClient(request, body);

    if (client instanceof Response) return client;

    const token = body.get("token");

    if (!token) return oauthError("invalid_request", "token is required");

    // token_type_hint is ignored, which RFC 7009 §2.1 allows: every token is looked up as a refresh token.
    const id = await hash(token);
    const grant = await this.options.store.takeRefreshToken(id);

    if (grant && grant.clientId !== client.clientId) {
      // Only the client it was issued to may revoke it (RFC 7009 §2.1); it was already taken, so put it back.
      await this.options.store.saveRefreshToken(id, grant);

      return oauthError("invalid_grant", "The token was issued to another client");
    }

    // Refresh tokens are base64url and never contain a dot; a JWT does.
    if (!grant && token.includes(".")) {
      return oauthError("unsupported_token_type", "Access tokens expire on their own; revoke the refresh token");
    }

    // RFC 7009 §2.2: an unknown, expired or already revoked token is also a success.
    return new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
  }

  /** RFC 7662, for your resource servers: whether an access token is active, with its claims. */
  async #introspect(request: Request): Promise<Response> {
    const body = new URLSearchParams(await request.text());
    const client = await this.#authenticateClient(request, body);

    if (client instanceof Response) return client;

    // RFC 7662 §2.1: the caller must be authorized, and a bare client_id proves nothing.
    if (authMethodOf(client) === "none") {
      return oauthError("invalid_client", "Public clients may not introspect tokens", 401);
    }

    const token = body.get("token");

    if (!token) return oauthError("invalid_request", "token is required");

    // Refresh tokens are not JWTs, so they always come back inactive.
    const claims = await verifyJwt(await this.#importedKeys(), token, "at+jwt");
    const active = claims?.iss === this.options.issuer && Number(claims.exp) > seconds();
    const tokenType = isObject(claims?.cnf) ? "DPoP" : "Bearer";

    return Response.json(active ? { ...claims, active, token_type: tokenType } : { active: false }, {
      headers: { "cache-control": "no-store" },
    });
  }

  /** OpenID Connect RP-Initiated Logout 1.0: checks the request, then hands it to your `logout` hook. */
  async #logout(request: Request): Promise<Response> {
    const params =
      request.method === "POST" ? new URLSearchParams(await request.clone().text()) : new URL(request.url).searchParams;
    const idTokenHint = params.get("id_token_hint");
    // An expired id_token is still a good hint (§2), so only its signature and issuer are checked.
    const hint = idTokenHint ? await verifyJwt(await this.#importedKeys(), idTokenHint, "JWT") : undefined;

    if (idTokenHint && hint?.iss !== this.options.issuer) {
      return oauthError("invalid_request", "id_token_hint is not an id_token from this provider");
    }

    const clientId = params.get("client_id") ?? (typeof hint?.aud === "string" ? hint.aud : null);

    if (hint && clientId !== hint.aud) return oauthError("invalid_request", "client_id does not match id_token_hint");

    const client = clientId ? await this.options.store.getClient(clientId) : undefined;

    if (clientId && !client) return oauthError("invalid_request", "Unknown client_id");

    const postLogoutRedirectUri = params.get("post_logout_redirect_uri");
    let redirectUri: string | undefined;

    if (postLogoutRedirectUri !== null) {
      if (!client?.postLogoutRedirectUris?.includes(postLogoutRedirectUri)) {
        return oauthError("invalid_request", "post_logout_redirect_uri is not registered for this client");
      }

      const url = new URL(postLogoutRedirectUri);
      const state = params.get("state");

      if (state !== null) url.searchParams.set("state", state);

      redirectUri = url.href;
    }

    return this.options.logout!(request, { client, sub: hint && String(hint.sub), redirectUri });
  }

  /** RFC 6749 §2.3: authenticates the client with HTTP Basic, form params, or just a client_id (public clients). */
  async #authenticateClient(request: Request, body: URLSearchParams): Promise<Client | Response> {
    const header = request.headers.get("authorization");
    let clientId = body.get("client_id");
    let secret = body.get("client_secret");
    let method: ClientAuthMethod = secret === null ? "none" : "client_secret_post";

    if (header) {
      const [id, password] = parseBasic(header) ?? [];

      if (password === undefined || secret !== null || (clientId !== null && clientId !== id)) {
        return oauthError("invalid_request", "Malformed or conflicting client authentication");
      }

      [clientId, secret, method] = [id!, password, "client_secret_basic"];
    }

    const client = clientId ? await this.options.store.getClient(clientId) : undefined;
    const expected = client && authMethodOf(client);
    const valid = client && method === expected && (method === "none" || (await secretMatches(secret!, client)));

    if (!valid) {
      const headers: Record<string, string> = header ? { "www-authenticate": 'Basic realm="token"' } : {};

      return oauthError("invalid_client", "Client authentication failed", 401, headers);
    }

    return client;
  }

  /** The access token part of a token response, bound to a DPoP key when `jkt` is set (RFC 9449 §6). */
  async #accessToken(sub: string, clientId: string, scope: string, now: number, jkt?: string) {
    const { issuer, accessTokenTtl = 3600 } = this.options;
    const [key] = await this.#importedKeys();

    const accessToken = await signJwt(
      key!,
      {
        iss: issuer,
        sub,
        aud: issuer,
        client_id: clientId,
        scope,
        iat: now,
        exp: now + accessTokenTtl,
        jti: randomToken(),
        cnf: jkt && { jkt },
      },
      "at+jwt", // RFC 9068
    );

    return { access_token: accessToken, token_type: jkt ? "DPoP" : "Bearer", expires_in: accessTokenTtl, scope };
  }

  /** Issues tokens for `grant`. The access token is bound to `jkt`, the refresh token to `grant.jkt`. */
  async #issueTokens(grant: Grant, scopes: string[], jkt?: string, nonce?: string): Promise<Response> {
    const { issuer, refreshTokenTtl = 30 * 86400, store } = this.options;
    const [key] = await this.#importedKeys();
    const now = seconds();
    const { clientId, sub, authTime } = grant;
    const access = await this.#accessToken(sub, clientId, scopes.join(" "), now, jkt);
    const refreshToken = randomToken();
    const body: Record<string, unknown> = { ...access, refresh_token: refreshToken };

    // Before the refresh token is saved: if the `claims` hook throws, no token is left behind that nobody received.
    if (scopes.includes("openid")) {
      const claims = (await this.options.claims?.(sub, scopes)) ?? {};

      body.id_token = await signJwt(key!, {
        ...claims,
        iss: issuer,
        sub,
        aud: clientId,
        iat: now,
        exp: now + access.expires_in,
        auth_time: authTime,
        nonce,
      });
    }

    // The new refresh token keeps the full original grant, even when this access token is narrower.
    await store.saveRefreshToken(await hash(refreshToken), {
      clientId,
      sub,
      scopes: grant.scopes,
      authTime,
      expiresAt: now + refreshTokenTtl,
      jkt: grant.jkt,
    });

    return Response.json(body, { headers: { "cache-control": "no-store" } });
  }

  async #userinfo(request: Request): Promise<Response> {
    const claims = await this.verifyAccessToken(request);

    if (!claims) {
      const scheme = request.headers
        .get("authorization")
        ?.match(/^(Bearer|DPoP) +\S+$/i)?.[1]
        ?.toLowerCase();
      // RFC 6750 §3.1: no error code when the request had no token at all.
      const challenge = scheme ? `${scheme === "dpop" ? "DPoP" : "Bearer"} error="invalid_token"` : "Bearer";

      return oauthError("invalid_token", "Missing, invalid or expired access token", 401, {
        "www-authenticate": challenge,
      });
    }

    const scopes = String(claims.scope).split(" ");

    if (!scopes.includes("openid")) {
      return oauthError("insufficient_scope", "The access token lacks the openid scope", 403, {
        "www-authenticate": 'Bearer error="insufficient_scope", scope="openid"',
      });
    }

    const sub = String(claims.sub);

    return Response.json(
      { ...(await this.options.claims?.(sub, scopes)), sub },
      { headers: { "cache-control": "no-store" } },
    );
  }
}

/** RFC 6749 §5.2 error body. */
function oauthError(error: string, description: string, status = 400, headers: Record<string, string> = {}): Response {
  return Response.json(
    { error, error_description: description },
    { status, headers: { "cache-control": "no-store", ...headers } },
  );
}

function redirect(uri: string, params: Record<string, string | null>): Response {
  const url = new URL(uri);

  for (const [key, value] of Object.entries(params)) if (value !== null) url.searchParams.set(key, value);

  return new Response(null, { status: 302, headers: { location: url.href, "cache-control": "no-store" } });
}

/** Decodes `Basic base64(urlencode(id):urlencode(secret))` (RFC 6749 §2.3.1). */
function parseBasic(header: string): [string, string] | undefined {
  const match = /^Basic +(\S+)$/i.exec(header);

  try {
    const decoded = atob(match?.[1] ?? "");
    const colon = decoded.indexOf(":");

    return colon > 0 ? [formDecode(decoded.slice(0, colon)), formDecode(decoded.slice(colon + 1))] : undefined;
  } catch {
    return undefined;
  }
}

/** A space-separated `scope` parameter, without duplicates or empty entries. */
function parseScope(value: string | null): string[] {
  return [...new Set(value?.split(" ").filter(Boolean))];
}

function authMethodOf(client: Client): ClientAuthMethod {
  const { tokenEndpointAuthMethod, clientSecret, clientSecretHash } = client;

  return tokenEndpointAuthMethod ?? (clientSecret || clientSecretHash ? "client_secret_basic" : "none");
}

/** 8 characters from USER_CODE_ALPHABET, uniformly: bytes from 240 (12 × 20) up are drawn again. */
function generateUserCode(): string {
  let code = "";

  while (code.length < 8) {
    for (const byte of crypto.getRandomValues(new Uint8Array(8))) {
      if (byte < 240 && code.length < 8) code += USER_CODE_ALPHABET[byte % 20];
    }
  }

  return code;
}

/** Where a user code's record is stored: typed codes may have any case, spaces or the dash. */
function userCodeId(userCode: string): Promise<string> {
  return hash(userCode.toUpperCase().replace(/[^A-Z]/g, ""));
}

function formDecode(value: string): string {
  return decodeURIComponent(value.replace(/\+/g, " "));
}

function hash(token: string): Promise<string> {
  return sha256(token).then(base64UrlEncode);
}

/** Compares digests so the time taken does not reveal how much of a secret matched. An empty secret never matches. */
async function secretMatches(secret: string, { clientSecret, clientSecretHash }: Client): Promise<boolean> {
  const expected = clientSecretHash ?? (await hash(clientSecret ?? ""));

  return secret !== "" && timingSafeEqual(await hash(secret), expected);
}

function seconds(): number {
  return Math.floor(Date.now() / 1000);
}
