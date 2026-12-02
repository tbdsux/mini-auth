import { base64UrlEncode, randomToken, sha256, timingSafeEqual } from "@tbdhdev/auth-core";
import { algOf, type ImportedKey, importKeys, type SigningJwk, signJwt, verifyJwt } from "./jwt.ts";

type Awaitable<T> = T | Promise<T>;

export type ClientAuthMethod = "client_secret_basic" | "client_secret_post" | "none";

export interface Client {
  clientId: string;
  /** Omit for public clients (SPAs, mobile apps), which authenticate with PKCE alone. */
  clientSecret?: string;
  /** Exact-match allow list; no wildcards or prefix matching. */
  redirectUris: string[];
  /** Defaults to `client_secret_basic` with a secret, `none` without. */
  tokenEndpointAuthMethod?: ClientAuthMethod;
  /**
   * Scopes this client may get with the client_credentials grant (machine-to-machine, RFC 6749 §4.4).
   * Omit to refuse the grant. Needs a confidential client; `openid` is never granted, as there is no user.
   */
  clientCredentialsScopes?: string[];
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
}

export interface AuthorizationCode extends Grant {
  redirectUri: string;
  codeChallenge: string;
  nonce?: string;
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
}

export interface User {
  sub: string;
  /** When the user logged in, in seconds since the epoch. Defaults to now. */
  authTime?: number;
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
   */
  authenticate: (request: Request, context: { client: Client; scopes: string[] }) => Awaitable<User | Response>;
  /** Claims for the id_token and `/userinfo`, such as `email` or `name`, for the granted scopes. */
  claims?: (sub: string, scopes: string[]) => Awaitable<Record<string, unknown>>;
  /** Defaults to `openid`, `profile`, `email` and `offline_access`. Requests for other scopes fail with `invalid_scope`. */
  scopes?: string[];
  /** Access and id_token lifetime in seconds. Defaults to 3600. */
  accessTokenTtl?: number;
  /** Refresh token lifetime in seconds, renewed on each use. Defaults to 30 days. */
  refreshTokenTtl?: number;
}

const CODE_TTL = 60;

const AUTH_METHODS: ClientAuthMethod[] = ["client_secret_basic", "client_secret_post", "none"];

export class OidcProvider {
  readonly options: OidcProviderOptions;
  #keys: Promise<ImportedKey[]> | undefined;

  constructor(options: OidcProviderOptions) {
    if (!options.keys.length) throw new Error("At least one signing key is required");

    options.keys.forEach(algOf);
    this.options = { ...options, issuer: options.issuer.replace(/\/$/, "") };
  }

  /** Routes a request to the endpoint under the issuer's path, or returns 404. */
  async handle(request: Request): Promise<Response> {
    const base = new URL(this.options.issuer).pathname.replace(/\/$/, "");
    const path = new URL(request.url).pathname;
    const route = path.startsWith(`${base}/`) ? path.slice(base.length) : "";
    const { method } = request;

    if (route === "/.well-known/openid-configuration" && method === "GET") return Response.json(this.metadata());

    if (route === "/jwks" && method === "GET") {
      return Response.json({ keys: (await this.#importedKeys()).map((key) => key.publicJwk) });
    }

    if (route === "/authorize" && (method === "GET" || method === "POST")) return this.#authorize(request);

    if (route === "/token" && method === "POST") return this.#token(request);

    if (route === "/revoke" && method === "POST") return this.#revoke(request);

    if (route === "/userinfo" && (method === "GET" || method === "POST")) return this.#userinfo(request);

    return new Response("Not found", { status: 404 });
  }

  /** The OpenID Connect discovery document. */
  metadata(): Record<string, unknown> {
    const { issuer } = this.options;

    return {
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      revocation_endpoint: `${issuer}/revoke`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/jwks`,
      scopes_supported: this.#scopes,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: [...new Set(this.options.keys.map(algOf))],
      token_endpoint_auth_methods_supported: AUTH_METHODS,
      revocation_endpoint_auth_methods_supported: AUTH_METHODS,
      code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true,
    };
  }

  get #scopes(): string[] {
    // offline_access is accepted so clients that ask for it work; refresh tokens are issued either way.
    return this.options.scopes ?? ["openid", "profile", "email", "offline_access"];
  }

  #importedKeys(): Promise<ImportedKey[]> {
    this.#keys ??= importKeys(this.options.keys);

    return this.#keys;
  }

  async #authorize(request: Request): Promise<Response> {
    const params =
      request.method === "POST" ? new URLSearchParams(await request.clone().text()) : new URL(request.url).searchParams;
    const clientId = params.get("client_id");
    const redirectUri = params.get("redirect_uri") ?? "";
    const client = clientId ? await this.options.store.getClient(clientId) : undefined;

    // RFC 6749 §4.1.2.1: with an unknown client or redirect_uri, tell the user instead of redirecting.
    if (!client) return oauthError("invalid_request", "Unknown client_id");

    if (!client.redirectUris.includes(redirectUri)) {
      return oauthError("invalid_request", "redirect_uri is not registered for this client");
    }

    const state = params.get("state");
    const { issuer } = this.options;

    const fail = (error: string, description: string) =>
      redirect(redirectUri, { error, error_description: description, state, iss: issuer });

    if (params.get("response_type") !== "code") {
      return fail("unsupported_response_type", "Only response_type=code is supported");
    }

    const scopes = parseScope(params.get("scope"));
    const unknown = scopes.filter((scope) => !this.#scopes.includes(scope));

    if (unknown.length) return fail("invalid_scope", `Unsupported scope: ${unknown.join(" ")}`);

    const codeChallenge = params.get("code_challenge") ?? "";

    if (params.get("code_challenge_method") !== "S256" || !/^[\w-]{43}$/.test(codeChallenge)) {
      return fail("invalid_request", "PKCE with code_challenge_method=S256 is required");
    }

    const user = await this.options.authenticate(request, { client, scopes });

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
      nonce: params.get("nonce") ?? undefined,
    });

    return redirect(redirectUri, { code, state, iss: issuer });
  }

  async #token(request: Request): Promise<Response> {
    const body = new URLSearchParams(await request.text());
    const client = await this.#authenticateClient(request, body);

    if (client instanceof Response) return client;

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

      return this.#issueTokens(code, code.scopes, code.nonce);
    }

    if (grantType === "refresh_token") {
      const grant = await this.options.store.takeRefreshToken(await hash(body.get("refresh_token") ?? ""));

      if (!grant || grant.clientId !== client.clientId || grant.expiresAt <= seconds()) {
        return oauthError("invalid_grant", "The refresh token is invalid, expired, used, or for another client");
      }

      // RFC 6749 §6: a refresh may narrow the scopes, never widen them.
      const requested = parseScope(body.get("scope"));

      if (requested.some((scope) => !grant.scopes.includes(scope))) {
        // The token was already taken; put it back so a bad scope does not log the user out.
        await this.options.store.saveRefreshToken(await hash(body.get("refresh_token")!), grant);

        return oauthError("invalid_scope", "Requested scopes exceed the original grant");
      }

      // An absent or empty scope keeps the original grant.
      return this.#issueTokens(grant, requested.length ? requested : grant.scopes);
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
      const tokens = await this.#accessToken(client.clientId, client.clientId, scopes.join(" "), seconds());

      return Response.json(tokens, { headers: { "cache-control": "no-store" } });
    }

    return oauthError(
      "unsupported_grant_type",
      "Only authorization_code, refresh_token and client_credentials are supported",
    );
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
    const valid =
      client &&
      method === expected &&
      (method === "none" || (!!client.clientSecret && (await safeEqual(secret!, client.clientSecret))));

    if (!valid) {
      const headers: Record<string, string> = header ? { "www-authenticate": 'Basic realm="token"' } : {};

      return oauthError("invalid_client", "Client authentication failed", 401, headers);
    }

    return client;
  }

  /** The access token part of a token response. */
  async #accessToken(sub: string, clientId: string, scope: string, now: number) {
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
      },
      "at+jwt", // RFC 9068
    );

    return { access_token: accessToken, token_type: "Bearer", expires_in: accessTokenTtl, scope };
  }

  async #issueTokens(grant: Grant, scopes: string[], nonce?: string): Promise<Response> {
    const { issuer, refreshTokenTtl = 30 * 86400, store } = this.options;
    const [key] = await this.#importedKeys();
    const now = seconds();
    const { clientId, sub, authTime } = grant;
    const access = await this.#accessToken(sub, clientId, scopes.join(" "), now);
    const refreshToken = randomToken();

    // The new refresh token keeps the full original grant, even when this access token is narrower.
    await store.saveRefreshToken(await hash(refreshToken), {
      clientId,
      sub,
      scopes: grant.scopes,
      authTime,
      expiresAt: now + refreshTokenTtl,
    });

    const body: Record<string, unknown> = { ...access, refresh_token: refreshToken };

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

    return Response.json(body, { headers: { "cache-control": "no-store" } });
  }

  async #userinfo(request: Request): Promise<Response> {
    const token = request.headers.get("authorization")?.match(/^Bearer +(\S+)$/i)?.[1];
    const claims = token ? await verifyJwt(await this.#importedKeys(), token, "at+jwt") : undefined;

    // RFC 6750 §3.1: no error code when the request had no token at all.
    if (!claims || claims.iss !== this.options.issuer || !(Number(claims.exp) > seconds())) {
      const challenge = token ? 'Bearer error="invalid_token"' : "Bearer";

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
  return client.tokenEndpointAuthMethod ?? (client.clientSecret ? "client_secret_basic" : "none");
}

function formDecode(value: string): string {
  return decodeURIComponent(value.replace(/\+/g, " "));
}

function hash(token: string): Promise<string> {
  return sha256(token).then(base64UrlEncode);
}

/** Compares digests so the time taken does not reveal how much of a secret matched. */
async function safeEqual(a: string, b: string): Promise<boolean> {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);

  return timingSafeEqual(x, y);
}

function seconds(): number {
  return Math.floor(Date.now() / 1000);
}
