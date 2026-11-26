import {
  type AuthorizeOptions,
  type AuthorizeResult,
  type CallbackChecks,
  type FetchLike,
  OAuth2Client,
  type OAuth2Tokens,
} from "../client.ts";
import { isObject, str } from "../errors.ts";
import type { IdTokenClaims } from "../oidc.ts";

const APPLE = "https://appleid.apple.com";

export interface AppleClientOptions {
  /** Services ID (web sign-in) or bundle ID (native). */
  clientId: string;
  /** Apple Developer team ID. */
  teamId: string;
  /** ID of the Sign in with Apple key. */
  keyId: string;
  /** Contents of the `.p8` key file (PEM). Used to sign the client secret; it never leaves this process. */
  privateKey: string;
  /** An Apple-compatible issuer instead, such as a local emulator. Its endpoints are discovered. */
  issuer?: string;
  fetch?: FetchLike;
}

/** No `nonce` option: Apple always returns an id_token, so a nonce is always sent. */
export interface AppleAuthorizeOptions extends Omit<AuthorizeOptions, "scopes" | "nonce"> {
  /** Defaults to `name email`. Either one switches Apple to `response_mode=form_post`. */
  scopes?: string[];
}

/**
 * The `user` field Apple posts on the user's first sign-in only. Save it then: Apple never sends it again.
 * It arrives through the browser unsigned, so only the name is kept; read the email from `idTokenClaims`.
 */
export interface AppleUser {
  name?: { firstName?: string; lastName?: string };
}

export interface AppleTokens extends OAuth2Tokens<AppleClaims> {
  user?: AppleUser;
}

/** Apple id_token claims. Apple sends booleans as strings in some cases. */
export interface AppleClaims extends IdTokenClaims {
  email?: string;
  email_verified?: boolean | "true" | "false";
  /** The address is an Apple private relay address. */
  is_private_email?: boolean | "true" | "false";
}

/**
 * Sign in with Apple. The client secret is a short-lived ES256 JWT signed with your key,
 * minted and cached here. With `name` or `email` scopes Apple POSTs the callback:
 * pass the form body (`new URLSearchParams(await request.text())`) to `callback`.
 */
export class AppleClient extends OAuth2Client<AppleClaims> {
  constructor({ teamId, keyId, privateKey, issuer, ...options }: AppleClientOptions) {
    const base = {
      ...options,
      clientSecret: appleClientSecret({ teamId, keyId, privateKey, clientId: options.clientId }),
      authMethod: "client_secret_post",
    } as const;

    super(
      issuer
        ? { ...base, issuer }
        : {
            ...base,
            issuer: APPLE,
            authorizationEndpoint: `${APPLE}/auth/authorize`,
            tokenEndpoint: `${APPLE}/auth/token`,
            revocationEndpoint: `${APPLE}/auth/revoke`,
            jwksUri: `${APPLE}/auth/keys`,
          },
    );
  }

  override authorize({
    scopes = ["name", "email"],
    params,
    ...options
  }: AppleAuthorizeOptions): Promise<AuthorizeResult> {
    return super.authorize({
      ...options,
      scopes,
      // Apple doesn't use the `openid` scope but still returns an id_token, so always send a nonce.
      nonce: true,
      params: { ...(scopes.length > 0 && { response_mode: "form_post" }), ...params },
    });
  }

  override async callback(callback: string | URL | URLSearchParams, checks: CallbackChecks): Promise<AppleTokens> {
    const tokens: AppleTokens = await super.callback(callback, checks);
    const user = callback instanceof URLSearchParams ? callback.get("user") : null;

    if (user) {
      try {
        const parsed: unknown = JSON.parse(user);

        const name = isObject(parsed) && isObject(parsed.name) ? parsed.name : undefined;

        // Unsigned browser input: keep only the string fields the type promises.
        if (isObject(parsed)) {
          tokens.user = { name: name && { firstName: str(name.firstName), lastName: str(name.lastName) } };
        }
      } catch {
        // Ignore a malformed `user` field: the verified id_token still identifies the user.
      }
    }

    return tokens;
  }
}

/** Returns a function that mints Apple's client secret JWT, reusing it until shortly before it expires. */
export function appleClientSecret(options: {
  teamId: string;
  keyId: string;
  privateKey: string;
  clientId: string;
  /** Lifetime in seconds. Default one hour (Apple allows up to six months). */
  expiresIn?: number;
}): () => Promise<string> {
  let cached: { jwt: string; expiresAt: number } | undefined;
  let key: Promise<CryptoKey> | undefined;

  return async () => {
    const now = Math.floor(Date.now() / 1000);

    if (cached && cached.expiresAt - 60 > now) return cached.jwt;

    key ??= crypto.subtle.importKey(
      "pkcs8",
      pemToDer(options.privateKey),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    const expiresAt = now + (options.expiresIn ?? 3600);
    const encode = (value: object) => base64Url(new TextEncoder().encode(JSON.stringify(value)));
    const data = `${encode({ alg: "ES256", kid: options.keyId })}.${encode({
      iss: options.teamId,
      sub: options.clientId,
      aud: APPLE,
      iat: now,
      exp: expiresAt,
    })}`;
    const signature = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      await key,
      new TextEncoder().encode(data),
    );

    cached = { jwt: `${data}.${base64Url(new Uint8Array(signature))}`, expiresAt };

    return cached.jwt;
  };
}

function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const body = pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");

  return Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
}

function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}
