import { timingSafeEqual } from "@tbdhdev/auth-core";

export type PasswordHashAlgorithm = "SHA-256" | "SHA-512";

export interface Pepper {
  /** Written into the hash as `k=<id>`, so `verify` knows which secret it needs. 1 to 16 letters or digits. */
  id: string;
  /** The server secret. Keep it out of the database: in an environment variable or a secret store. */
  secret: string;
}

interface CommonOptions {
  /** A server secret mixed into the password (HMAC-SHA256) before hashing. */
  pepper?: Pepper;
  /** Longest password accepted, in UTF-16 code units (`password.length`). Default 256. */
  maxLength?: number;
}

export interface VerifyOptions {
  /** The peppers `stored` may have been hashed with: the current one, and older ones while they are rotated out. */
  pepper?: Pepper | Pepper[];
  /** Longer passwords return false without being hashed. Default 256. */
  maxLength?: number;
}

export interface Pbkdf2Options extends CommonOptions {
  algorithm?: "pbkdf2";
  /** PBKDF2 iterations. Default 100,000: the most Cloudflare Workers allows. */
  iterations?: number;
  /** HMAC hash for PBKDF2. Default "SHA-512". */
  hash?: PasswordHashAlgorithm;
}

export interface ScryptOptions extends CommonOptions {
  algorithm: "scrypt";
  /** CPU and memory cost N, a power of two. Memory used is 128 * blockSize * cost bytes. Default 16,384 (16 MiB). */
  cost?: number;
  /** Block size r. Default 8. */
  blockSize?: number;
  /** Parallelization p: the work is repeated p times, without using more memory. Default 5. */
  parallelization?: number;
}

/** PBKDF2 unless `algorithm` is "scrypt". */
export type HashOptions = Pbkdf2Options | ScryptOptions;

export interface PwnedOptions {
  /** Defaults to the global `fetch`. Pass your own to add a timeout. */
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
}

export const DEFAULT_ITERATIONS = 100_000;

export const DEFAULT_HASH: PasswordHashAlgorithm = "SHA-512";

// Web Crypto takes iterations as an unsigned 32-bit integer.
const MAX_ITERATIONS = 2 ** 32 - 1;

// OWASP's scrypt setting with the least memory: N=2^14, r=8, p=5.
export const DEFAULT_SCRYPT_COST: number = 2 ** 14;
export const DEFAULT_SCRYPT_BLOCK_SIZE = 8;
export const DEFAULT_SCRYPT_PARALLELIZATION = 5;

// Caps the memory a stored string can make `verify` allocate (128 * r * N bytes).
const MAX_SCRYPT_MEMORY = 2 ** 30;

export const DEFAULT_MAX_LENGTH = 256;

// scrypt rounds (times r) between pauses that let the event loop run: about 10 ms of work.
const SCRYPT_WORK_PER_PAUSE = 2 ** 15;

const NAMES = { "SHA-256": "sha256", "SHA-512": "sha512" } as const;

const PEPPER_ID = /^[A-Za-z0-9]{1,16}$/;

// $pbkdf2-<hash>$i=<iterations>$<salt>$<key>, salt and key in unpadded base64 (PHC string format).
// Or $scrypt$ln=<log2 N>,r=<r>,p=<p>$<salt>$<key>. A peppered hash adds ",k=<pepper id>" to the parameters.
const FORMAT =
  /^\$(?:pbkdf2-(sha256|sha512)\$i=([1-9]\d{0,9})|scrypt\$ln=([1-9]\d?),r=([1-9]\d?),p=([1-9]\d?))(?:,k=([A-Za-z0-9]{1,16}))?\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

type Params = (
  | { algorithm: "pbkdf2"; iterations: number; hash: PasswordHashAlgorithm }
  | { algorithm: "scrypt"; ln: number; r: number; p: number }
) & { /** Pepper id. */ k?: string | undefined };

/** Hashes a password (NFKC-normalized) with PBKDF2 or scrypt and a random 16-byte salt into a self-describing string. */
export async function hash(password: string, options: HashOptions = {}): Promise<string> {
  const params = resolve(options);
  const { pepper, maxLength = DEFAULT_MAX_LENGTH } = options;

  if (isTooLong(password, maxLength)) throw new Error(`password is longer than ${maxLength} characters`);

  if (pepper && (!PEPPER_ID.test(pepper.id) || typeof pepper.secret !== "string" || !pepper.secret))
    throw new Error("invalid pepper: id must be 1 to 16 letters or digits, secret a non-empty string");

  if (params.algorithm === "pbkdf2") {
    const { iterations, hash: algorithm } = params;

    if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ITERATIONS)
      throw new Error(`invalid iterations: ${iterations}`);

    if (!Object.hasOwn(NAMES, algorithm)) throw new Error(`unsupported hash: ${algorithm}`);
  } else if (!validScrypt(params)) {
    throw new Error(`invalid scrypt options: ${JSON.stringify(options)}`);
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await derive(await prepare(password, pepper), salt, params);

  return `${header(params)}${toBase64(salt)}$${toBase64(key)}`;
}

/**
 * Checks a password against a string from `hash`. A malformed string or an over-long password returns false. Throws
 * when `stored` names a pepper that `options.pepper` doesn't have: that is a configuration error, not a wrong password.
 */
export async function verify(password: string, stored: string, options: VerifyOptions = {}): Promise<boolean> {
  const parsed = parse(stored);

  if (isTooLong(password, options.maxLength) || !parsed) return false;

  const { k } = parsed.params;
  // A hash without `k` was made without a pepper, and is checked without one.
  const pepper = [options.pepper ?? []].flat().find((candidate) => candidate.id === k);

  if (k && !pepper) throw new Error(`no pepper with id "${k}"`);

  const actual = await derive(await prepare(password, pepper), parsed.salt, parsed.params);

  return timingSafeEqual(actual, parsed.key);
}

/**
 * The raw scrypt key, to build or verify a stored format other than `hash`'s. The password is used as given: unlike
 * `hash`, nothing normalizes it. Compare keys in constant time.
 */
export async function scrypt(
  password: string,
  salt: Uint8Array<ArrayBuffer>,
  options: Pick<ScryptOptions, "cost" | "blockSize" | "parallelization"> & {
    /** Bytes of key to return. Default 32. */
    keyLength?: number;
  } = {},
): Promise<Uint8Array<ArrayBuffer>> {
  const { keyLength = 32 } = options;
  const params = resolve({ ...options, algorithm: "scrypt" });

  if (!validScrypt(params) || !Number.isInteger(keyLength) || keyLength < 1)
    throw new Error(`invalid scrypt options: ${JSON.stringify(options)}`);

  return derive(new TextEncoder().encode(password), salt, params, keyLength);
}

/** True when `stored` is malformed or was hashed with another algorithm, pepper or other settings than `options`. */
export function needsRehash(stored: string, options: HashOptions = {}): boolean {
  return !parse(stored) || !stored.startsWith(header(resolve(options)));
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

  if (!res.ok) {
    // Free the connection: an unread body keeps it open in Node and Workers.
    await res.body?.cancel();

    throw new Error(`Pwned Passwords API answered ${res.status}`);
  }

  // One "SUFFIX:COUNT" per line.
  for (const line of (await res.text()).split("\n")) {
    const [candidate, count] = line.trim().split(":");

    if (candidate === suffix && Number(count) > 0) return true;
  }

  return false;
}

function isTooLong(password: string, maxLength = DEFAULT_MAX_LENGTH): boolean {
  // NaN (say, from an unset environment variable) would turn the limit off.
  if (!(maxLength > 0)) throw new Error(`invalid maxLength: ${maxLength}`);

  return password.length > maxLength;
}

/** The password's bytes for the key derivation: NFKC-normalized UTF-8, or its HMAC-SHA256 under the pepper. */
async function prepare(password: string, pepper: Pepper | undefined): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = new TextEncoder().encode(password.normalize("NFKC"));

  if (!pepper) return bytes;

  const secret = new TextEncoder().encode(pepper.secret);
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

  return new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes));
}

/** Fills in the defaults. Only `hash` validates the result. */
function resolve(options: HashOptions): Params {
  const k = options.pepper?.id;

  if (options.algorithm === "scrypt") {
    const {
      cost = DEFAULT_SCRYPT_COST,
      blockSize: r = DEFAULT_SCRYPT_BLOCK_SIZE,
      parallelization: p = DEFAULT_SCRYPT_PARALLELIZATION,
    } = options;

    return { algorithm: "scrypt", ln: Math.log2(cost), r, p, k };
  }

  return {
    k,
    algorithm: "pbkdf2",
    iterations: options.iterations ?? DEFAULT_ITERATIONS,
    hash: options.hash ?? DEFAULT_HASH,
  };
}

/** Everything of the stored string before the salt. */
function header(params: Params): string {
  const settings =
    params.algorithm === "pbkdf2"
      ? `$pbkdf2-${NAMES[params.hash]}$i=${params.iterations}`
      : `$scrypt$ln=${params.ln},r=${params.r},p=${params.p}`;

  return `${settings}${params.k ? `,k=${params.k}` : ""}$`;
}

/** The stored format holds ln, r and p in two digits each. */
function validScrypt(params: Params): params is Extract<Params, { algorithm: "scrypt" }> {
  if (params.algorithm !== "scrypt") return false;

  const { ln, r, p } = params;

  return (
    [ln, r, p].every((value) => Number.isInteger(value) && value >= 1 && value <= 99) &&
    128 * r * 2 ** ln <= MAX_SCRYPT_MEMORY
  );
}

async function derive(
  bytes: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  params: Params,
  scryptKeyLength = 32,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey("raw", bytes, "PBKDF2", false, ["deriveBits"]);

  const pbkdf2 = async (
    input: Uint8Array<ArrayBuffer>,
    iterations: number,
    digest: PasswordHashAlgorithm,
    length: number,
  ) =>
    new Uint8Array(
      await crypto.subtle.deriveBits({ name: "PBKDF2", hash: digest, salt: input, iterations }, key, length * 8),
    );

  if (params.algorithm === "pbkdf2")
    return pbkdf2(salt, params.iterations, params.hash, params.hash === "SHA-256" ? 32 : 64);

  // scrypt (RFC 7914): PBKDF2 stretches the password into p blocks, ROMix makes each memory-hard, PBKDF2 folds
  // them into the key.
  const { r, p } = params;
  const blocks = await pbkdf2(salt, 1, "SHA-256", p * 128 * r);
  // shortcut: reads the bytes as native 32-bit words, so it is only right on little-endian CPUs (every runtime
  // this targets); switch to DataView if a big-endian one ever matters.
  const words = new Uint32Array(blocks.buffer);
  const memory = new Uint32Array(32 * r * 2 ** params.ln);

  for (let i = 0; i < p; i++) await roMix(words.subarray(i * 32 * r, (i + 1) * 32 * r), memory, r);

  return pbkdf2(blocks, 1, "SHA-256", scryptKeyLength);
}

const pause = () => new Promise((done) => setTimeout(done, 0));

/** scryptROMix on a block of 32 * r words; `V` holds N such blocks. Pauses now and then so other work can run. */
async function roMix(X: Uint32Array, V: Uint32Array, r: number): Promise<void> {
  const size = X.length;
  const N = V.length / size;
  const Y = new Uint32Array(size);
  const x = new Uint32Array(16);
  const z = new Uint32Array(16);
  const interval = Math.ceil(SCRYPT_WORK_PER_PAUSE / r);

  for (let i = 0; i < N; i++) {
    if ((i + 1) % interval === 0) await pause();

    V.set(X, i * size);
    blockMix(X, Y, x, z, r);
  }

  for (let i = 0; i < N; i++) {
    if ((i + 1) % interval === 0) await pause();

    const offset = (X[size - 16]! & (N - 1)) * size;

    for (let k = 0; k < size; k++) X[k] = X[k]! ^ V[offset + k]!;

    blockMix(X, Y, x, z, r);
  }
}

/** scryptBlockMix in place; `Y`, `x` and `z` are scratch space. */
function blockMix(B: Uint32Array, Y: Uint32Array, x: Uint32Array, z: Uint32Array, r: number): void {
  for (let k = 0; k < 16; k++) x[k] = B[B.length - 16 + k]!;

  for (let i = 0; i < 2 * r; i++) {
    for (let k = 0; k < 16; k++) x[k] = x[k]! ^ B[i * 16 + k]!;

    salsa20_8(x, z);
    // Even blocks fill the first half of the output, odd blocks the second.
    Y.set(x, ((i >> 1) + (i & 1) * r) * 16);
  }

  B.set(Y);
}

/** The Salsa20/8 core, in place. */
function salsa20_8(x: Uint32Array, z: Uint32Array): void {
  z.set(x);

  for (let round = 0; round < 4; round++) {
    quarter(z, 0, 4, 8, 12);
    quarter(z, 5, 9, 13, 1);
    quarter(z, 10, 14, 2, 6);
    quarter(z, 15, 3, 7, 11);
    quarter(z, 0, 1, 2, 3);
    quarter(z, 5, 6, 7, 4);
    quarter(z, 10, 11, 8, 9);
    quarter(z, 15, 12, 13, 14);
  }

  for (let k = 0; k < 16; k++) x[k] = x[k]! + z[k]!;
}

function quarter(z: Uint32Array, a: number, b: number, c: number, d: number): void {
  z[b] = z[b]! ^ rotl(z[a]! + z[d]!, 7);
  z[c] = z[c]! ^ rotl(z[b]! + z[a]!, 9);
  z[d] = z[d]! ^ rotl(z[c]! + z[b]!, 13);
  z[a] = z[a]! ^ rotl(z[d]! + z[c]!, 18);
}

function rotl(value: number, bits: number): number {
  return (value << bits) | (value >>> (32 - bits));
}

function parse(stored: string) {
  const match = typeof stored === "string" ? FORMAT.exec(stored) : null;

  if (!match) return undefined;

  const [, name, iterations, ln, r, p, k, salt = "", key = ""] = match;

  const params: Params = name
    ? { algorithm: "pbkdf2", iterations: Number(iterations), hash: name === "sha256" ? "SHA-256" : "SHA-512", k }
    : { algorithm: "scrypt", ln: Number(ln), r: Number(r), p: Number(p), k };

  const valid = params.algorithm === "pbkdf2" ? params.iterations <= MAX_ITERATIONS : validScrypt(params);
  const keyLength = params.algorithm === "pbkdf2" && params.hash === "SHA-512" ? 64 : 32;

  try {
    const parsed = { params, salt: fromBase64(salt), key: fromBase64(key) };

    if (!valid || parsed.salt.length < 16 || parsed.key.length !== keyLength) return undefined;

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
