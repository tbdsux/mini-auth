import { base64UrlEncode, randomToken, sha256 } from "@tbdhdev/auth-core";

/** Signs DPoP proofs (RFC 9449) with one key pair, and keeps each server's latest nonce. */
export interface DPoP {
  /** A proof JWT for one request. Pass the access token when calling a resource server, for the `ath` claim. */
  proof(method: string, url: string, accessToken?: string): Promise<string>;
  /** Keeps the `DPoP-Nonce` a response carried, for later proofs to the same origin (RFC 9449 §8, §9). */
  saveNonce(url: string, res: Response): void;
}

/**
 * DPoP for an ES256 (P-256) key pair. Make it non-extractable and keep it for as long as its tokens live:
 * `crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])`.
 */
export function createDPoP(keyPair: CryptoKeyPair): DPoP {
  const { algorithm } = keyPair.privateKey;

  if (algorithm.name !== "ECDSA" || (algorithm as { namedCurve?: string }).namedCurve !== "P-256") {
    throw new Error("DPoP needs an ECDSA P-256 (ES256) key pair");
  }

  const nonces = new Map<string, string>();

  return {
    async proof(method, url, accessToken) {
      const { origin, pathname } = new URL(url);
      const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
      const header = { typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y } };
      // htu is the URL without query and fragment (§4.2); undefined claims drop out of the JSON.
      const payload = {
        jti: randomToken(),
        htm: method.toUpperCase(),
        htu: `${origin}${pathname}`,
        iat: Math.floor(Date.now() / 1000),
        ath: accessToken === undefined ? undefined : base64UrlEncode(await sha256(accessToken)),
        nonce: nonces.get(origin),
      };
      const input = `${encodeJson(header)}.${encodeJson(payload)}`;
      const signature = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        keyPair.privateKey,
        new TextEncoder().encode(input),
      );

      return `${input}.${base64UrlEncode(new Uint8Array(signature))}`;
    },

    saveNonce(url, res) {
      const nonce = res.headers.get("dpop-nonce");

      if (nonce) nonces.set(new URL(url).origin, nonce);
    },
  };
}

function encodeJson(value: unknown): string {
  return base64UrlEncode(new TextEncoder().encode(JSON.stringify(value)));
}
