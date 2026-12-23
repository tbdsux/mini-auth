import { base64UrlEncode, sha256 } from "@tbdhdev/auth-core";
import { verifyEmbeddedJwk } from "./jwt.ts";

/** Seconds a DPoP proof's `iat` may be off from now, either way. */
const PROOF_WINDOW = 60;

/**
 * Checks the request's DPoP proof (RFC 9449 §4.3). Returns `{ jkt }`, the proof key's JWK thumbprint, with `jkt`
 * unset when the request has no proof; undefined when the proof is invalid. Pass the access token at a resource
 * server, so the proof's `ath` is checked too.
 */
export async function checkDpop(request: Request, accessToken?: string): Promise<{ jkt?: string } | undefined> {
  const proof = request.headers.get("dpop");

  if (proof === null) return {};

  // Several DPoP headers arrive joined by commas, which a JWT never contains.
  const verified = proof.includes(",") ? undefined : await verifyEmbeddedJwk(proof, "dpop+jwt");

  if (!verified) return undefined;

  const { jwk, payload } = verified;
  const { iat, htu } = payload;

  if (typeof iat !== "number" || typeof htu !== "string") return undefined;

  const { origin, pathname } = new URL(request.url);
  const target = URL.parse(htu);
  const age = Math.floor(Date.now() / 1000) - iat;

  if (
    typeof payload.jti !== "string" ||
    !payload.jti ||
    payload.htm !== request.method ||
    // The URL without query and fragment, compared after normalizing (§4.3, check 9).
    `${target?.origin}${target?.pathname}` !== `${origin}${pathname}` ||
    !(Math.abs(age) <= PROOF_WINDOW) ||
    (accessToken !== undefined && payload.ath !== base64UrlEncode(await sha256(accessToken)))
  ) {
    return undefined;
  }

  return { jkt: await thumbprint(jwk) };
}

/** RFC 7638: SHA-256 of the key's required members, in lexicographic order, as compact JSON. */
async function thumbprint(jwk: Record<string, unknown>): Promise<string> {
  const { kty, crv, x, y, n, e } = jwk;
  const members = kty === "EC" ? { crv, kty, x, y } : { e, kty, n };

  return base64UrlEncode(await sha256(JSON.stringify(members)));
}
