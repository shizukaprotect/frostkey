// FrostKey core: pure functions on top of the Web Crypto API.
// Works unchanged in modern browsers and in Node.js >= 22 (globalThis.crypto).

import { deriveAesKey, encodeKdf, decodeKdf, checkCost, DEFAULT_KDF, KDF_BYTES, type Kdf } from "./kdf.ts";
import { estimate, type Dictionary } from "./strength.ts";
export type { Dictionary } from "./strength.ts";

const enc = new TextEncoder();
const dec = new TextDecoder();

export const PBKDF2_ITERATIONS = 600_000; // OWASP 2023 recommendation for PBKDF2-HMAC-SHA256

// ---------- encoding helpers ----------

export function toHex(buf: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function toBase64(buf: ArrayBuffer | Uint8Array): string {
  let s = "";
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromBase64(str: string): Uint8Array<ArrayBuffer> {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function fromBase64Url(str: string): Uint8Array<ArrayBuffer> {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return fromBase64(s);
}

// ---------- hashing ----------

export const HASHES = ["SHA-1", "SHA-256", "SHA-384", "SHA-512"] as const;
export type HashName = (typeof HASHES)[number];

export async function digest(algorithm: HashName, data: string | Uint8Array<ArrayBuffer>): Promise<string> {
  if (!HASHES.includes(algorithm)) throw new Error(`unsupported hash: ${algorithm}`);
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  return toHex(await crypto.subtle.digest(algorithm, bytes));
}

// ---------- AES-256-GCM with a password ----------
// FK2 (current): "FK2." + base64( kdf[9] | salt[16] | iv[12] | ciphertext+tag ), header as GCM AAD.
// FK1 (legacy, decrypt only): "FK1." + base64( salt[16] | iv[12] | ciphertext+tag ), PBKDF2 600k.

const TEXT_HEADER = KDF_BYTES + 16 + 12;

async function legacyKey(password: string, salt: Uint8Array<ArrayBuffer>, iterations: number): Promise<CryptoKey> {
  return deriveAesKey(password, salt, { id: "pbkdf2", iterations });
}

export async function encryptText(plaintext: string, password: string, kdf: Kdf = DEFAULT_KDF): Promise<string> {
  if (!password) throw new Error("password is required");
  const header = new Uint8Array(TEXT_HEADER);
  header.set(encodeKdf(kdf), 0);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  header.set(salt, KDF_BYTES);
  header.set(iv, KDF_BYTES + 16);
  const key = await deriveAesKey(password, salt, kdf);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header }, key, enc.encode(plaintext)));
  const blob = new Uint8Array(TEXT_HEADER + ct.length);
  blob.set(header, 0);
  blob.set(ct, TEXT_HEADER);
  return `FK2.${toBase64(blob)}`;
}

/** Decrypts FK2 and legacy FK1 payloads. `legacyIterations` only applies to FK1, which does not store it. */
export async function decryptText(payload: string, password: string, legacyIterations = PBKDF2_ITERATIONS): Promise<string> {
  const [magic, body] = String(payload).trim().split(".");
  if ((magic !== "FK1" && magic !== "FK2") || !body) throw new Error("not a FrostKey payload");
  let blob: Uint8Array<ArrayBuffer>;
  try { blob = fromBase64(body); } catch { throw new Error("payload is not valid base64"); }
  let key: CryptoKey, iv: Uint8Array<ArrayBuffer>, ct: Uint8Array<ArrayBuffer>, aad: Uint8Array<ArrayBuffer> | undefined;
  if (magic === "FK1") {
    if (blob.length < 16 + 12 + 16) throw new Error("payload is truncated");
    await checkCost({ id: "pbkdf2", iterations: legacyIterations });
    key = await legacyKey(password, blob.slice(0, 16), legacyIterations);
    iv = blob.slice(16, 28);
    ct = blob.slice(28);
  } else {
    if (blob.length < TEXT_HEADER + 16) throw new Error("payload is truncated");
    aad = blob.slice(0, TEXT_HEADER);
    const kdf = decodeKdf(blob);
    await checkCost(kdf);
    key = await deriveAesKey(password, blob.slice(KDF_BYTES, KDF_BYTES + 16), kdf);
    iv = blob.slice(KDF_BYTES + 16, TEXT_HEADER);
    ct = blob.slice(TEXT_HEADER);
  }
  try {
    const pt = await crypto.subtle.decrypt(aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv }, key, ct);
    return dec.decode(pt);
  } catch {
    throw new Error("wrong password or tampered data");
  }
}

// ---------- file encryption ----------
// Binary format (all integers big-endian):
//   "FKF1" (4) | PBKDF2 iterations u32 (4) | salt (16) | iv (12) | AES-256-GCM ciphertext+tag
// The 36-byte header is authenticated as GCM additional data, so the iteration count and
// salt cannot be swapped. The plaintext is: name length u16 | file name UTF-8 | file bytes,
// so the original name comes back on decryption.

const FILE_MAGIC = enc.encode("FKF1");
const FILE_HEADER = 4 + 4 + 16 + 12;
export const FILE_EXTENSION = ".fkey";
export const MAX_FILE_BYTES = 256 * 1024 * 1024; // whole file is held in memory twice
const MIN_ITER = 100_000;
const MAX_ITER = 10_000_000; // refuse files that would make the browser hang

export function isEncryptedFile(data: Uint8Array): boolean {
  return data.length >= FILE_MAGIC.length && FILE_MAGIC.every((b, i) => data[i] === b);
}

/** Strip any path and characters that are unsafe in file names; cap at 200 UTF-8 bytes. */
export function safeFileName(name: string): string {
  let n = (name.split(/[\\/]/).pop() ?? "").replace(/[\u0000-\u001f\u007f<>:"|?*]/g, "_").trim();
  if (!n || n === "." || n === "..") n = "file";
  while (enc.encode(n).length > 200) n = n.slice(0, -1);
  return n;
}

export async function encryptFile(
  data: Uint8Array<ArrayBuffer>, name: string, password: string, iterations = PBKDF2_ITERATIONS,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!password) throw new Error("password is required");
  if (data.length > MAX_FILE_BYTES) throw new Error("file is larger than 256 MB");
  const nameBytes = enc.encode(safeFileName(name));
  const header = new Uint8Array(FILE_HEADER);
  header.set(FILE_MAGIC, 0);
  new DataView(header.buffer).setUint32(4, iterations);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  header.set(salt, 8);
  header.set(iv, 24);

  const plain = new Uint8Array(2 + nameBytes.length + data.length);
  new DataView(plain.buffer).setUint16(0, nameBytes.length);
  plain.set(nameBytes, 2);
  plain.set(data, 2 + nameBytes.length);

  const key = await legacyKey(password, salt, iterations);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header }, key, plain));
  plain.fill(0);
  const out = new Uint8Array(FILE_HEADER + ct.length);
  out.set(header, 0);
  out.set(ct, FILE_HEADER);
  return out;
}

export async function decryptFile(
  blob: Uint8Array<ArrayBuffer>, password: string,
): Promise<{ name: string; data: Uint8Array<ArrayBuffer> }> {
  if (!isEncryptedFile(blob)) throw new Error("not a FrostKey file");
  if (blob.length < FILE_HEADER + 16 + 2) throw new Error("file is truncated");
  const header = blob.slice(0, FILE_HEADER);
  const iterations = new DataView(header.buffer).getUint32(4);
  if (iterations < MIN_ITER || iterations > MAX_ITER) throw new Error("unsupported key-derivation settings");
  await checkCost({ id: "pbkdf2", iterations });
  const key = await legacyKey(password, header.slice(8, 24), iterations);
  let plain: Uint8Array<ArrayBuffer>;
  try {
    plain = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: header.slice(24, 36), additionalData: header }, key, blob.slice(FILE_HEADER),
    ));
  } catch {
    throw new Error("wrong password or tampered file");
  }
  const nameLen = new DataView(plain.buffer).getUint16(0);
  if (2 + nameLen > plain.length) throw new Error("file is corrupted");
  const name = safeFileName(dec.decode(plain.subarray(2, 2 + nameLen)));
  return { name, data: plain.slice(2 + nameLen) };
}

// ---------- password generator (unbiased) ----------

export const CHARSETS = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.<>?/~",
} as const;
export type CharsetName = keyof typeof CHARSETS;

/** Uniform integer in [0, n): rejection sampling avoids the modulo bias of `random % n`. */
export function randomIndex(n: number): number {
  if (!Number.isInteger(n) || n < 1 || n > 0x100000000) throw new RangeError(`bad range: ${n}`);
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  let v: number;
  do { crypto.getRandomValues(buf); v = buf[0]!; } while (v >= limit);
  return v % n;
}

export function generatePassword(length = 20, sets: readonly CharsetName[] = ["lower", "upper", "digits", "symbols"]): string {
  const chosen = sets.map((s) => CHARSETS[s]).filter(Boolean);
  if (!chosen.length) throw new Error("pick at least one character set");
  if (length < chosen.length) throw new Error("length is shorter than the number of sets");
  // one character from every chosen set, the rest from the union, then shuffle
  const all = chosen.join("");
  const out = chosen.map((cs) => cs[randomIndex(cs.length)]!);
  while (out.length < length) out.push(all[randomIndex(all.length)]!);
  for (let i = out.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [out[i], out[j]] = [out[j]!, out[i]!];
  }
  return out.join("");
}

// ---------- password strength ----------

const COMMON = new Set([
  "password", "123456", "12345678", "123456789", "qwerty", "abc123", "111111", "letmein",
  "iloveyou", "admin", "welcome", "monkey", "dragon", "football", "sifre", "parola", "123123",
  "12345", "1234567", "1234567890", "000000", "qwerty123", "1q2w3e4r", "password1", "passw0rd",
  "sunshine", "princess", "baseball", "shadow", "master", "superman", "trustno1", "hello",
  "freedom", "whatever", "charlie", "michael", "starwars", "qazwsx", "login", "121212", "654321",
  "666666", "987654321", "asdasd", "qweqwe", "asd123", "qwe123", "sifre123", "parola123",
  "galatasaray", "fenerbahce", "besiktas", "trabzonspor", "istanbul", "ankara", "askim", "seni",
]);
const COMMON_DICT: Dictionary = { name: "common", words: COMMON };

export type NoteCode = "common" | "repeat" | "sequence" | "year" | "short" | "mix" | "words" | "pattern" | "personal";

export interface StrengthReport {
  entropy: number;
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  crackTime: string;
  /** English advice, one per entry in `codes` */
  notes: string[];
  /** language-neutral codes for the same advice, for translated UIs */
  codes: NoteCode[];
}

/** Words from what the user said about themselves (name, birth year, pet, city…). */
export function personalDictionary(text: string): Dictionary {
  const words = new Set(text.toLowerCase().split(/[\s,;/]+/u).filter((w) => w.length >= 2));
  return { name: "personal", words, personal: true };
}

/**
 * Strength estimate in bits: the lower of a character-set estimate and a pattern estimate
 * (strength.ts) that knows dictionary words, names, years, sequences and separators.
 * Pass the built-in word lists as `dictionaries` once they are loaded.
 */
export function analyzePassword(pw: string, dictionaries: readonly Dictionary[] = []): StrengthReport {
  const notes: string[] = [];
  const codes: NoteCode[] = [];
  const note = (code: NoteCode, text: string): void => { codes.push(code); notes.push(text); };
  if (!pw) return { entropy: 0, score: 0, label: "empty", crackTime: "instant", notes, codes };

  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;

  const unique = new Set(pw).size;
  // characters beyond the first repetition of a symbol add less information
  const effectiveLen = unique + (pw.length - unique) * 0.5;
  let entropy = effectiveLen * Math.log2(pool);

  const lower = pw.toLowerCase();
  if (COMMON.has(lower) || COMMON.has(lower.replace(/[0-9!]+$/, ""))) {
    entropy = Math.min(entropy, 10);
    note("common", "This is one of the most common passwords.");
  }
  if (/(.)\1{2,}/.test(pw)) { entropy -= 8; note("repeat", "Avoid repeating the same character."); }
  if (/(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|wert|asdf|zxcv)/i.test(pw)) {
    entropy -= 10; note("sequence", "Avoid sequences like 1234 or qwerty.");
  }
  if (/^(19|20)\d{2}$/.test(pw.slice(-4))) { entropy -= 6; note("year", "Years at the end are easy to guess."); }
  const est = estimate(pw, [COMMON_DICT, ...dictionaries]);
  const kinds = new Set(est.tokens.map((t) => t.kind));
  const words = est.tokens.filter((t) => t.kind === "dictionary" || t.kind === "word" || t.kind === "personal").length;
  if (est.bits < entropy) {
    entropy = est.bits;
    if (kinds.has("year") && !codes.includes("year")) note("year", "Years at the end are easy to guess.");
    if (kinds.has("sequence") && !codes.includes("sequence")) note("sequence", "Avoid sequences like 1234 or qwerty.");
    if (kinds.has("repeat") && !codes.includes("repeat")) note("repeat", "Avoid repeating the same character.");
    if (kinds.has("personal")) note("personal", "It contains your personal information: a targeted attacker tries that first.");
    if (words && !codes.includes("common")) note("words", "It is built from words or names: cracking tools try those first.");
    if (words && est.tokens.length >= 3 && (kinds.has("year") || kinds.has("digits") || kinds.has("separator"))) {
      note("pattern", "Word + separator + number patterns are among the first that cracking tools try.");
    }
  }
  if (pw.length < 12) note("short", "Use at least 12 characters.");
  if (pool <= 36) note("mix", "Mix upper case, digits and symbols.");
  entropy = Math.max(0, Math.round(entropy * 10) / 10);

  const score = (entropy < 28 ? 0 : entropy < 36 ? 1 : entropy < 60 ? 2 : entropy < 80 ? 3 : 4) as StrengthReport["score"];
  const label = ["very weak", "weak", "fair", "strong", "very strong"][score]!;
  return { entropy, score, label, crackTime: crackTime(entropy), notes, codes };
}

export type CrackUnit = "instant" | "seconds" | "minutes" | "hours" | "days" | "years" | "centuries";

/** Offline attack against a fast hash: 1e10 guesses/second, average case = half the space. */
export function crackTimeParts(entropy: number, guessesPerSecond = 1e10): { value: number; unit: CrackUnit } {
  const seconds = 2 ** entropy / 2 / guessesPerSecond;
  const units: [CrackUnit, number][] = [["years", 31_557_600], ["days", 86_400], ["hours", 3_600], ["minutes", 60], ["seconds", 1]];
  if (seconds < 1) return { value: 0, unit: "instant" };
  for (const [unit, size] of units) {
    if (seconds >= size) {
      const v = seconds / size;
      if (unit === "years" && v >= 1e6) return { value: 0, unit: "centuries" };
      return { value: v < 10 ? Math.round(v * 10) / 10 : Math.round(v), unit };
    }
  }
  return { value: 0, unit: "instant" };
}

/** English rendering of crackTimeParts, e.g. "7.8 years". */
export function crackTime(entropy: number, guessesPerSecond = 1e10): string {
  const { value, unit } = crackTimeParts(entropy, guessesPerSecond);
  if (unit === "instant") return "instant";
  if (unit === "centuries") return "centuries+";
  return `${value < 10 ? value.toFixed(1) : value.toLocaleString("en-US")} ${unit}`;
}

// ---------- JWT inspection (decode only, never trusts it) ----------

export type JwtIssue = { code: "alg-none" } | { code: "hmac"; alg: string } | { code: "expired" } | { code: "no-exp" } | { code: "not-yet" };

export interface JwtReport {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signature: string;
  /** English warnings, one per entry in `issues` */
  warnings: string[];
  issues: JwtIssue[];
}

function parseJwtPart(part: string, what: string): Record<string, unknown> {
  try { return JSON.parse(dec.decode(fromBase64Url(part))) as Record<string, unknown>; }
  catch { throw new Error(`${what} is not valid base64url JSON`); }
}

export function decodeJwt(token: string): JwtReport {
  const parts = String(token).trim().split(".");
  if (parts.length !== 3) throw new Error("a JWT has three dot-separated parts");
  const header = parseJwtPart(parts[0]!, "header");
  const payload = parseJwtPart(parts[1]!, "payload");
  const warnings: string[] = [];
  const issues: JwtIssue[] = [];
  const alg = String(header["alg"] ?? "");
  if (!alg || alg.toLowerCase() === "none") {
    issues.push({ code: "alg-none" }); warnings.push('alg is "none": the token is unsigned and must be rejected.');
  }
  if (/^HS/.test(alg)) {
    issues.push({ code: "hmac", alg }); warnings.push(`${alg} uses a shared secret; make sure it is long and random.`);
  }
  const now = Math.floor(Date.now() / 1000);
  const exp = payload["exp"], nbf = payload["nbf"];
  if (typeof exp === "number" && exp < now) { issues.push({ code: "expired" }); warnings.push("The token has expired (exp is in the past)."); }
  if (exp === undefined) { issues.push({ code: "no-exp" }); warnings.push("No exp claim: the token never expires."); }
  if (typeof nbf === "number" && nbf > now) { issues.push({ code: "not-yet" }); warnings.push("The token is not valid yet (nbf is in the future)."); }
  return { header, payload, signature: parts[2]!, warnings, issues };
}

// ---------- breach check (Have I Been Pwned, k-anonymity) ----------
// Only the first 5 hex characters of the password's SHA-1 leave the device. The API answers with
// every suffix that shares that prefix; the match is done locally. "Add-Padding" makes the
// service pad each answer with fake zero-count rows so its size reveals nothing either.

export const HIBP_ORIGIN = "https://api.pwnedpasswords.com";

export async function pwnedRange(password: string): Promise<{ prefix: string; suffix: string }> {
  const hash = (await digest("SHA-1", password)).toUpperCase();
  return { prefix: hash.slice(0, 5), suffix: hash.slice(5) };
}

/** Count for `suffix` in a range response ("SUFFIX:COUNT" lines); 0 when absent or padding. */
export function countInRange(body: string, suffix: string): number {
  const want = suffix.toUpperCase();
  for (const line of body.split(/\r?\n/)) {
    const [s, c] = line.trim().split(":");
    if (s?.toUpperCase() === want) return Number.parseInt(c ?? "0", 10) || 0;
  }
  return 0;
}

export type Fetcher = (url: string, init: RequestInit) => Promise<Pick<Response, "ok" | "status" | "text">>;

export async function pwnedCount(password: string, fetcher: Fetcher = (u, i) => fetch(u, i)): Promise<number> {
  if (!password) throw new Error("enter a password first");
  const { prefix, suffix } = await pwnedRange(password);
  const res = await fetcher(`${HIBP_ORIGIN}/range/${prefix}`, {
    headers: { "Add-Padding": "true" },
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (!res.ok) throw new Error(`breach service answered ${res.status}`);
  return countInRange(await res.text(), suffix);
}

// ---------- JWT signature verification ----------
// Supports HS256/384/512 (shared secret), RS256/384/512 and PS256/384/512 (RSA public key),
// ES256/384/512 (EC public key) and EdDSA (Ed25519 public key). Keys: a PEM "PUBLIC KEY"
// (SPKI), a JWK, or, for HS*, the secret as text.
// Algorithm confusion is refused: an HS* token is never checked against something that looks
// like a public key (an attacker could sign with the public key as the HMAC secret), and an
// asymmetric token is never checked against a plain secret.

export interface JwtVerdict {
  valid: boolean;
  alg: string;
  /** Reasons to distrust the key itself, even when the signature is valid. */
  weaknesses: JwtWeakness[];
  /** Claims that did not match what was expected (only checked when the signature is valid). */
  mismatches: { claim: "iss" | "aud"; expected: string; actual: string }[];
}
export type JwtWeakness = "short-secret" | "small-rsa" | "roca";
export interface JwtExpect { iss?: string; aud?: string }

const HASH: Record<string, string> = { "256": "SHA-256", "384": "SHA-384", "512": "SHA-512" };
const EC: Record<string, { curve: string; sigLen: number }> = {
  ES256: { curve: "P-256", sigLen: 64 }, ES384: { curve: "P-384", sigLen: 96 }, ES512: { curve: "P-521", sigLen: 132 },
};

type ParsedKey =
  | { kind: "secret"; bytes: Uint8Array<ArrayBuffer> }
  | { kind: "spki"; der: Uint8Array<ArrayBuffer> }
  | { kind: "jwk"; jwk: JsonWebKey };

// ---- minimal DER reading/writing: just enough for PKCS#1 keys and X.509 certificates ----
function derLength(n: number): number[] {
  if (n < 128) return [n];
  const bytes: number[] = [];
  for (; n > 0; n = Math.floor(n / 256)) bytes.unshift(n & 255);
  return [0x80 | bytes.length, ...bytes];
}
function der(tag: number, ...content: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const body = new Uint8Array(content.reduce((n, c) => n + c.length, 0));
  let o = 0;
  for (const c of content) { body.set(c, o); o += c.length; }
  return new Uint8Array([tag, ...derLength(body.length), ...body]);
}
/** Reads one TLV at `pos`: returns its tag, where its content starts and where it ends. */
function tlv(buf: Uint8Array, pos: number): { tag: number; start: number; end: number } {
  if (pos + 2 > buf.length) throw new Error("the certificate is malformed");
  const tag = buf[pos]!;
  let len = buf[pos + 1]!;
  let start = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || start + n > buf.length) throw new Error("the certificate is malformed");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start + i]!;
    start += n;
  }
  if (start + len > buf.length) throw new Error("the certificate is malformed");
  return { tag, start, end: start + len };
}
/** PKCS#1 RSAPublicKey -> SubjectPublicKeyInfo (rsaEncryption OID, NULL parameters). */
function pkcs1ToSpki(pkcs1: Uint8Array): Uint8Array<ArrayBuffer> {
  const rsaOid = new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]);
  return der(0x30, der(0x30, rsaOid), der(0x03, new Uint8Array([0]), pkcs1));
}
/** Certificate -> tbsCertificate -> subjectPublicKeyInfo (the 7th field, 6th without the version). */
function certToSpki(cert: Uint8Array): Uint8Array<ArrayBuffer> {
  const outer = tlv(cert, 0);
  const tbs = tlv(cert, outer.start);
  if (outer.tag !== 0x30 || tbs.tag !== 0x30) throw new Error("the certificate is malformed");
  let pos = tbs.start;
  if (cert[pos] === 0xa0) pos = tlv(cert, pos).end; // [0] version
  for (let i = 0; i < 5; i++) pos = tlv(cert, pos).end; // serial, signature, issuer, validity, subject
  const spki = tlv(cert, pos);
  if (spki.tag !== 0x30) throw new Error("the certificate is malformed");
  return cert.slice(pos, spki.end);
}
function pemBody(t: string, label: string): Uint8Array<ArrayBuffer> | null {
  const m = new RegExp(`-----BEGIN ${label}-----([\\s\\S]+?)-----END ${label}-----`).exec(t);
  if (!m) return null;
  try { return fromBase64(m[1]!.replace(/\s+/g, "")); } catch { throw new Error("the PEM key is not valid base64"); }
}

function keyType(alg: unknown): string {
  return ({ HS: "oct", RS: "RSA", PS: "RSA", ES: "EC", Ed: "OKP" } as Record<string, string>)[String(alg).slice(0, 2)] ?? "";
}

function parseKey(text: string, header: Record<string, unknown>): ParsedKey {
  const t = text.trim();
  if (!t) throw new Error("enter the secret or public key");
  if (/PRIVATE KEY-----/.test(t)) throw new Error("never paste a private key; use the public key");
  const spki = pemBody(t, "PUBLIC KEY");
  if (spki) return { kind: "spki", der: spki };
  const pkcs1 = pemBody(t, "RSA PUBLIC KEY");
  if (pkcs1) return { kind: "spki", der: pkcs1ToSpki(pkcs1) };
  const cert = pemBody(t, "CERTIFICATE");
  if (cert) return { kind: "spki", der: certToSpki(cert) };
  if (t.startsWith("{")) {
    let parsed: JsonWebKey & { keys?: (JsonWebKey & { kid?: string })[] };
    try { parsed = JSON.parse(t); } catch { throw new Error("the JWK is not valid JSON"); }
    let jwk: JsonWebKey & { kid?: string; use?: string } = parsed;
    if (Array.isArray(parsed.keys)) {
      // A set is published; a shared secret in one is either leaked or an invitation to mix up the two.
      const secrets = parsed.keys.filter((k) => k.kty === "oct").length;
      if (secrets && secrets < parsed.keys.length) throw new Error("the JWKS mixes shared secrets with public keys");
      // a JWKS: pick the key named by the token's kid
      const kid = typeof header["kid"] === "string" ? header["kid"] : undefined;
      if (kid === undefined) {
        if (parsed.keys.length !== 1) throw new Error("the token has no kid, so paste a single key instead of a JWKS");
        jwk = parsed.keys[0]!;
      } else {
        let found = parsed.keys.filter((k) => k.kid === kid);
        // RFC 7517 section 4.5 lets keys of different types share a kid; the token's alg tells them apart.
        if (found.length > 1) found = found.filter((k) => k.kty === keyType(header["alg"]));
        if (!found.length) throw new Error(`no key in the JWKS has kid ${kid}`);
        if (found.length > 1) throw new Error(`several keys in the JWKS have kid ${kid}`);
        jwk = found[0]!;
      }
    }
    if ((jwk as { d?: unknown }).d !== undefined) {
      throw new Error("never paste a private key; use the public key");
    }
    if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes("verify")) throw new Error("this key is not for signatures");
    if (jwk.use !== undefined && jwk.use !== "sig") throw new Error("this key is not for signatures");
    const sameAlg = (x: unknown, y: unknown): boolean => x === y || (["EdDSA", "Ed25519"].includes(String(x)) && ["EdDSA", "Ed25519"].includes(String(y)));
    if (jwk.alg !== undefined && !sameAlg(jwk.alg, header["alg"])) throw new Error(`the key is for ${jwk.alg}, not ${String(header["alg"])}`);
    return { kind: "jwk", jwk };
  }
  return { kind: "secret", bytes: enc.encode(t) };
}

/** Base64url as RFC 7515 defines it. Looser decoding would give one signature many spellings. */
function strictBase64Url(part: string): Uint8Array<ArrayBuffer> {
  const bytes = /^[A-Za-z0-9_-]*$/.test(part) && part.length % 4 !== 1 ? fromBase64Url(part) : null;
  // The last character may hold unused bits; they must be zero.
  if (!bytes || toBase64(bytes).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_") !== part) {
    throw new Error("the token is not strict base64url: it has padding, spaces or stray characters");
  }
  return bytes;
}

const MIN_RSA_BITS = 2048; // RFC 7518 section 3.3
const ROCA_PRIMES = [11, 13, 17, 19, 37, 53, 61, 71, 73, 79, 97, 103, 107, 109, 127, 151, 157];

/**
 * Whether an RSA modulus was made by the flawed library behind CVE-2017-15361 (ROCA). Its primes
 * are powers of 65537 modulo many small primes, so the modulus is too; a sound key passes all of
 * these tests by chance about once in 2^27.
 */
export function isRoca(modulus: Uint8Array): boolean {
  return ROCA_PRIMES.every((p) => {
    const rest = modulus.reduce((acc, b) => (acc * 256 + b) % p, 0);
    let power = 1;
    do {
      if (power === rest) return true;
      power = (power * 65_537) % p;
    } while (power !== 1);
    return false;
  });
}

async function keyWeaknesses(key: CryptoKey, hashBytes: number): Promise<JwtWeakness[]> {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  if (jwk.kty === "oct") return fromBase64Url(jwk.k ?? "").length < hashBytes ? ["short-secret"] : []; // RFC 7518 section 3.2
  if (jwk.kty !== "RSA") return [];
  const e = fromBase64Url(jwk.e ?? "");
  // With an exponent of 1 anyone can write a "signature"; an even one is not a key at all.
  if ((e.at(-1) ?? 0) % 2 === 0 || (e.length === 1 && e[0] === 1)) throw new Error("the RSA key is broken: its public exponent is unusable");
  const n = fromBase64Url(jwk.n ?? "");
  const out: JwtWeakness[] = [];
  if (n.length * 8 - Math.clz32(n[0] ?? 0) + 24 < MIN_RSA_BITS) out.push("small-rsa");
  if (isRoca(n)) out.push("roca");
  return out;
}

/** Checks the signature of a compact JWS, whatever its payload is. Claims are left to `verifyJwt`. */
export async function verifyJws(token: string, keyText: string): Promise<Omit<JwtVerdict, "mismatches">> {
  const parts = String(token).trim().split(".");
  if (parts.length !== 3) throw new Error("a JWT has three dot-separated parts");
  const header = parseJwtPart(parts[0]!, "header");
  const alg = String(header["alg"] ?? "");
  const sig = parts.map(strictBase64Url)[2]!;
  if (!alg || alg.toLowerCase() === "none") throw new Error("the token is unsigned (alg none)");
  // RFC 7515 section 4.1.11: a token that lists critical extensions this verifier does not
  // implement must be rejected. FrostKey implements none, so any "crit" is refused.
  if (header["crit"] !== undefined) throw new Error("the token has critical header extensions (crit) that FrostKey does not support");
  const data = enc.encode(`${parts[0]}.${parts[1]}`);
  const key = parseKey(keyText, header);
  const bits = alg.slice(2);
  const hash = HASH[bits];

  let algo: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams | HmacImportParams;
  let verifyParams: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  if (/^HS(256|384|512)$/.test(alg)) {
    if (key.kind === "spki" || (key.kind === "jwk" && key.jwk.kty !== "oct")) {
      throw new Error("refusing to check an HS token with a public key (algorithm confusion)");
    }
    algo = { name: "HMAC", hash: hash! };
    verifyParams = "HMAC";
  } else if (/^(RS|PS|ES)(256|384|512)$/.test(alg) || alg === "EdDSA" || alg === "Ed25519") {
    if (key.kind === "secret" || (key.kind === "jwk" && key.jwk.kty === "oct")) {
      throw new Error(`${alg} needs a public key, not a secret`);
    }
    if (alg.startsWith("RS")) { algo = { name: "RSASSA-PKCS1-v1_5", hash: hash! }; verifyParams = "RSASSA-PKCS1-v1_5"; }
    else if (alg.startsWith("PS")) { algo = { name: "RSA-PSS", hash: hash! }; verifyParams = { name: "RSA-PSS", saltLength: Number(bits) / 8 }; }
    else if (alg.startsWith("ES")) {
      const ec = EC[alg]!;
      if (sig.length !== ec.sigLen) return { valid: false, alg, weaknesses: [] };
      algo = { name: "ECDSA", namedCurve: ec.curve };
      verifyParams = { name: "ECDSA", hash: hash! };
    } else { algo = { name: "Ed25519" }; verifyParams = "Ed25519"; }
  } else {
    throw new Error(`unsupported algorithm: ${alg}`);
  }

  let cryptoKey: CryptoKey;
  try {
    if (key.kind === "secret") cryptoKey = await crypto.subtle.importKey("raw", key.bytes, algo, true, ["verify"]);
    else if (key.kind === "spki") cryptoKey = await crypto.subtle.importKey("spki", key.der, algo, true, ["verify"]);
    else cryptoKey = await crypto.subtle.importKey("jwk", { ...key.jwk, key_ops: ["verify"], ext: true }, algo, true, ["verify"]);
  } catch {
    throw new Error(`the key does not fit ${alg}`);
  }
  const weaknesses = await keyWeaknesses(cryptoKey, Number(bits) / 8);
  return { valid: await crypto.subtle.verify(verifyParams, cryptoKey, sig, data), alg, weaknesses };
}

export async function verifyJwt(token: string, keyText: string, expect: JwtExpect = {}): Promise<JwtVerdict> {
  const { payload } = decodeJwt(token);
  const { valid, alg, weaknesses } = await verifyJws(token, keyText);
  const mismatches: JwtVerdict["mismatches"] = [];
  if (valid) {
    const iss = expect.iss?.trim();
    if (iss && payload["iss"] !== iss) mismatches.push({ claim: "iss", expected: iss, actual: String(payload["iss"] ?? "—") });
    const aud = expect.aud?.trim();
    const auds = Array.isArray(payload["aud"]) ? payload["aud"].map(String) : payload["aud"] === undefined ? [] : [String(payload["aud"])];
    if (aud && !auds.includes(aud)) mismatches.push({ claim: "aud", expected: aud, actual: auds.join(", ") || "—" });
  }
  return { valid, alg, weaknesses, mismatches };
}
