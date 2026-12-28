// Signatures for files, in the format of the minisign tool: Ed25519 over the BLAKE2b-512 hash of the file.
//
//   public key    "untrusted comment: ..."   base64("Ed" || key id, 8 || public key, 32)
//   signature     "untrusted comment: ..."   base64("ED" || key id, 8 || signature, 64)
//                 "trusted comment: ..."     base64(signature over the 64 bytes above || comment)
//   private key   "untrusted comment: ..."   base64("Ed" || "Sc" || "B2" || salt, 32 || ops, 8 || mem, 8 ||
//                     (key id, 8 || seed, 32 || public key, 32 || BLAKE2b-256 checksum, 32) XOR scrypt(password))
//
// Older signatures begin with "Ed" and sign the file itself instead of its hash. They can be checked, not made.
// The untrusted comment is not signed, so it is never shown.

import { blake2b } from "@noble/hashes/blake2.js";
import { concat, fromBase64, fromBase64Url, toBase64 } from "./bytes.ts";
import type { ByteSource } from "./files.ts";
import { checkCost, deriveScrypt } from "./kdf.ts";
import { okpFlaw } from "./keys.ts";

type Bytes = Uint8Array<ArrayBuffer>;
export interface SignPublicKey { id: Bytes; key: Bytes }
export interface SignPrivateKey extends SignPublicKey { seed: Bytes }
export interface Signature { hashed: boolean; id: Bytes; signature: Bytes; comment: string; commentSignature: Bytes }

const enc = new TextEncoder();
const UNTRUSTED = "untrusted comment: ", TRUSTED = "trusted comment: ";
const LOG_N = 17; // 128 MiB; the settings travel in the key file
const CHUNK = 4 * 1024 * 1024;
const MAX_OLD = 512 * 1024 * 1024; // an old signature needs the whole file in memory
const MAX_COMMENT = 8_000;

const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.reduce((d, x, i) => d | (x ^ b[i]!), 0) === 0;
const isTag = (b: Uint8Array, at: number, tag: string): boolean => b[at] === tag.charCodeAt(0) && b[at + 1] === tag.charCodeAt(1);
/** The key id as minisign prints it: the eight bytes read as a little-endian number. */
export const keyIdText = (id: Uint8Array): string => [...id].reverse().map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();

function unpack(line: string | undefined, length: number, message: string): Bytes {
  let out: Bytes;
  try { out = fromBase64(line ?? ""); } catch { throw new Error(message); }
  if (out.length !== length || toBase64(out) !== line) throw new Error(message);
  return out;
}
const linesOf = (text: string): string[] => text.replace(/^\ufeff/, "").replace(/\s+$/, "").split(/\r?\n/);

// ---------- Ed25519 through Web Crypto ----------
const PKCS8 = Uint8Array.from([0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20]); // RFC 8410
async function supported<T>(work: Promise<T>): Promise<T> {
  try { return await work; } catch (e) {
    if ((e as Error).name === "NotSupportedError") throw new Error("this browser is too old for Ed25519 signatures");
    throw e;
  }
}
const privateKey = (seed: Bytes, extractable = false): Promise<CryptoKey> =>
  supported(crypto.subtle.importKey("pkcs8", concat(PKCS8, seed), "Ed25519", extractable, ["sign"]));
async function publicFromSeed(seed: Bytes): Promise<Bytes> {
  return fromBase64Url((await crypto.subtle.exportKey("jwk", await privateKey(seed, true))).x!);
}
async function valid(key: Bytes, signature: Bytes, data: Bytes): Promise<boolean> {
  return crypto.subtle.verify("Ed25519", await supported(crypto.subtle.importKey("raw", key, "Ed25519", false, ["verify"])), signature, data);
}

// ---------- keys ----------
export async function newSignKey(): Promise<SignPrivateKey> {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  return { id: crypto.getRandomValues(new Uint8Array(8)), seed, key: await publicFromSeed(seed) };
}
export const publicKeyLine = (k: SignPublicKey): string => toBase64(concat(enc.encode("Ed"), k.id, k.key));
export const publicKeyFile = (k: SignPublicKey): string => `${UNTRUSTED}minisign public key ${keyIdText(k.id)}\n${publicKeyLine(k)}\n`;

export function parsePublicKey(text: string): SignPublicKey {
  if (!text.trim()) throw new Error("enter the public key first");
  const lines = linesOf(text.trim());
  const bytes = unpack(lines[lines[0]!.startsWith(UNTRUSTED.trim()) ? 1 : 0]?.trim(), 42, "this is not a minisign public key");
  if (!isTag(bytes, 0, "Ed")) throw new Error("this is not a minisign public key");
  const key = bytes.slice(10);
  if (okpFlaw("Ed25519", key)) throw new Error("the Ed25519 key is broken: anyone can sign for it");
  return { id: bytes.slice(2, 10), key };
}

const checksum = (id: Bytes, secret: Bytes): Uint8Array => blake2b(concat(enc.encode("Ed"), id, secret), { dkLen: 32 });
/** The scrypt cost in the file is given as libsodium's limits on operations and memory; this turns them into log2 N. */
export function scryptCost(ops: bigint, mem: bigint): number {
  const o = ops < 32_768n ? 32_768n : ops;
  const small = o < mem / 32n;
  const max = small ? o / 32n : mem / 1024n; // r is 8
  let logN = 1;
  while (logN < 63 && 1n << BigInt(logN) <= max / 2n) logN++;
  const p = small ? 1n : (o / 4n) / (1n << BigInt(logN)) / 8n;
  if (p !== 1n || logN < 10 || logN > 20) throw new Error("unsupported key-derivation settings");
  return logN;
}
function number64(n: bigint): Bytes {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, true);
  return out;
}

export async function privateKeyFile(k: SignPrivateKey, password: string, logN = LOG_N): Promise<string> {
  if (!password) throw new Error("password is required");
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const secret = concat(k.seed, k.key);
  const plain = concat(k.id, secret, checksum(k.id, secret));
  const stream = await deriveScrypt(password, salt, logN, plain.length);
  plain.forEach((b, i) => { plain[i] = b ^ stream[i]!; });
  const mem = 1024n << BigInt(logN);
  const body = concat(enc.encode("EdScB2"), salt, number64(mem / 32n), number64(mem), plain);
  return `${UNTRUSTED}minisign encrypted secret key\n${toBase64(body)}\n`;
}

export async function openPrivateKey(text: string, password: string): Promise<SignPrivateKey> {
  const bytes = unpack(linesOf(text)[1]?.trim(), 158, "this is not a minisign private key");
  if (!isTag(bytes, 0, "Ed") || !isTag(bytes, 4, "B2")) throw new Error("this is not a minisign private key");
  const body = bytes.slice(54);
  const locked = isTag(bytes, 2, "Sc");
  if (locked) {
    if (!password) throw new Error("password is required");
    const v = new DataView(bytes.buffer);
    const logN = scryptCost(v.getBigUint64(38, true), v.getBigUint64(46, true));
    await checkCost({ id: "scrypt", logN });
    const stream = await deriveScrypt(password, bytes.slice(6, 38), logN, body.length);
    body.forEach((b, i) => { body[i] = b ^ stream[i]!; });
  } else if (bytes[2] !== 0 || bytes[3] !== 0) throw new Error("unsupported key-derivation settings");
  const id = body.slice(0, 8), secret = body.slice(8, 72), seed = secret.slice(0, 32), key = secret.slice(32);
  if (locked && !same(checksum(id, secret), body.slice(72))) throw new Error("wrong password, or the key file is damaged");
  if (!same(await publicFromSeed(seed), key)) throw new Error("the key file is damaged");
  return { id, seed, key };
}

// ---------- signatures ----------
async function hashOf(source: ByteSource, progress?: (done: number) => void): Promise<Bytes> {
  const h = blake2b.create({ dkLen: 64 });
  for (let at = 0; at < source.size; at += CHUNK) {
    h.update(await source.read(at, Math.min(CHUNK, source.size - at)));
    progress?.(Math.min(1, (at + CHUNK) / source.size));
  }
  return new Uint8Array(h.digest());
}

export async function signFile(source: ByteSource, k: SignPrivateKey, comment: string, progress?: (done: number) => void): Promise<string> {
  if (/[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u2028\u2029]/.test(comment)) throw new Error("the comment must be one line");
  if (enc.encode(comment).length > MAX_COMMENT) throw new Error("the comment is too long");
  const key = await privateKey(k.seed);
  const digest = await hashOf(source, progress);
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", key, digest));
  const global = new Uint8Array(await crypto.subtle.sign("Ed25519", key, concat(signature, enc.encode(comment))));
  return `${UNTRUSTED}signature from FrostKey\n${toBase64(concat(enc.encode("ED"), k.id, signature))}\n${TRUSTED}${comment}\n${toBase64(global)}\n`;
}

export function parseSignature(text: string): Signature {
  const bad = "this is not a minisign signature";
  const lines = linesOf(text);
  if (lines.length !== 4 || !lines[0]!.startsWith(UNTRUSTED.trim()) || !lines[2]!.startsWith(TRUSTED)) throw new Error(bad);
  const bytes = unpack(lines[1], 74, bad);
  if (!isTag(bytes, 0, "ED") && !isTag(bytes, 0, "Ed")) throw new Error(bad);
  return {
    hashed: isTag(bytes, 0, "ED"), id: bytes.slice(2, 10), signature: bytes.slice(10),
    comment: lines[2]!.slice(TRUSTED.length), commentSignature: unpack(lines[3], 64, bad),
  };
}

/** Gives the trusted comment back, or throws. */
export async function verifyFile(source: ByteSource, signatureText: string, k: SignPublicKey, progress?: (done: number) => void): Promise<string> {
  const s = parseSignature(signatureText);
  if (!same(s.id, k.id)) throw new Error("the signature was made with another key");
  if (!s.hashed && source.size > MAX_OLD) throw new Error("old signatures can be checked for files up to 512 MB");
  const data = s.hashed ? await hashOf(source, progress) : await source.read(0, source.size);
  if (!(await valid(k.key, s.signature, data))) throw new Error("the signature does not match: the file or the signature was changed");
  if (!(await valid(k.key, s.commentSignature, concat(s.signature, enc.encode(s.comment))))) throw new Error("the comment of the signature was changed");
  return s.comment;
}
