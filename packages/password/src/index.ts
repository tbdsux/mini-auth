import { timingSafeEqual } from "@tbdhdev/auth-core";

export type PasswordHashAlgorithm = "SHA-256" | "SHA-512";

export interface HashOptions {
  /** PBKDF2 iterations. Default 100,000: the most Cloudflare Workers allows. */
  iterations?: number;
  /** HMAC hash for PBKDF2. Default "SHA-512". */
  hash?: PasswordHashAlgorithm;
}

export interface PwnedOptions {
  /** Defaults to the global `fetch`. Pass your own to add a timeout. */
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
}

export const DEFAULT_ITERATIONS = 100_000;

export const DEFAULT_HASH: PasswordHashAlgorithm = "SHA-512";

// Web Crypto takes iterations as an unsigned 32-bit integer.
const MAX_ITERATIONS = 2 ** 32 - 1;

const NAMES = { "SHA-256": "sha256", "SHA-512": "sha512" } as const;

// $pbkdf2-<hash>$i=<iterations>$<salt>$<key>, salt and key in unpadded base64 (PHC string format).
const FORMAT = /^\$pbkdf2-(sha256|sha512)\$i=([1-9]\d{0,9})\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

/** Hashes a password (NFKC-normalized) with PBKDF2 and a random 16-byte salt into a self-describing string. */
export async function hash(password: string, options: HashOptions = {}): Promise<string> {
  const { iterations = DEFAULT_ITERATIONS, hash: algorithm = DEFAULT_HASH } = options;

  if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ITERATIONS)
    throw new Error(`invalid iterations: ${iterations}`);

  if (!Object.hasOwn(NAMES, algorithm)) throw new Error(`unsupported hash: ${algorithm}`);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await derive(password, salt, iterations, algorithm);

  return `$pbkdf2-${NAMES[algorithm]}$i=${iterations}$${toBase64(salt)}$${toBase64(key)}`;
}

/** Checks a password against a string from `hash`. A malformed string returns false. */
export async function verify(password: string, stored: string): Promise<boolean> {
  const parsed = parse(stored);

  if (!parsed) return false;

  const actual = await derive(password, parsed.salt, parsed.iterations, parsed.algorithm);

  return timingSafeEqual(actual, parsed.key);
}

/** True when `stored` is malformed or was hashed with other iterations or another hash than `options`. */
export function needsRehash(stored: string, options: HashOptions = {}): boolean {
  const { iterations = DEFAULT_ITERATIONS, hash: algorithm = DEFAULT_HASH } = options;
  const parsed = parse(stored);

  return !parsed || parsed.iterations !== iterations || parsed.algorithm !== algorithm;
}

/**
 * True when `password` is in Have I Been Pwned's breach corpus. Sends only the first 5 hex characters of its SHA-1
 * (k-anonymity range API). Throws when the API fails, so you choose whether to fail open.
 */
export async function isPwned(password: string, options: PwnedOptions = {}): Promise<boolean> {
  const fetchFn = options.fetch ?? fetch;
  // Not NFKC-normalized like `hash`: the corpus holds passwords as they leaked.
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(password)));
  const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  const suffix = hex.slice(5);

  // Padding adds fake zero-count entries, so the response size doesn't hint at which prefix was asked for.
  const res = await fetchFn(`https://api.pwnedpasswords.com/range/${hex.slice(0, 5)}`, {
    headers: { "add-padding": "true" },
    redirect: "manual",
  });

  if (!res.ok) throw new Error(`Pwned Passwords API answered ${res.status}`);

  // One "SUFFIX:COUNT" per line.
  for (const line of (await res.text()).split("\n")) {
    const [candidate, count] = line.trim().split(":");

    if (candidate === suffix && Number(count) > 0) return true;
  }

  return false;
}

async function derive(
  password: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
  algorithm: PasswordHashAlgorithm,
): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = new TextEncoder().encode(password.normalize("NFKC"));
  const key = await crypto.subtle.importKey("raw", bytes, "PBKDF2", false, ["deriveBits"]);
  const bits = algorithm === "SHA-256" ? 256 : 512;

  return new Uint8Array(
    await crypto.subtle.deriveBits({ name: "PBKDF2", hash: algorithm, salt, iterations }, key, bits),
  );
}

function parse(stored: string) {
  const match = typeof stored === "string" ? FORMAT.exec(stored) : null;

  if (!match) return undefined;

  const [, name, iterations = "", salt = "", key = ""] = match;
  const algorithm: PasswordHashAlgorithm = name === "sha256" ? "SHA-256" : "SHA-512";

  try {
    const parsed = { algorithm, iterations: Number(iterations), salt: fromBase64(salt), key: fromBase64(key) };

    if (
      parsed.iterations > MAX_ITERATIONS ||
      parsed.salt.length < 16 ||
      parsed.key.length !== (algorithm === "SHA-256" ? 32 : 64)
    )
      return undefined;

    return parsed;
  } catch {
    return undefined;
  }
}

function toBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/=+$/, "");
}

/** Throws on input that isn't base64 (atob accepts it unpadded). */
function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}
