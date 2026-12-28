// age v1 (https://age-encryption.org/v1) with a passphrase or with age's own keys (age-keys.ts), so
// files can be opened with the age and rage command-line tools and vice versa.
//
//   header   "age-encryption.org/v1\n"
//            "-> scrypt <salt, base64> <log2 N>\n" <wrapped file key, base64>\n
//            (or one "-> X25519" or "-> mlkem768x25519" stanza for each public key)
//            "--- " <HMAC-SHA256 of the header up to "---", base64>\n
//   payload  nonce (16) | ChaCha20-Poly1305 chunks of 64 KiB plaintext
//
// The 16-byte file key is wrapped with ChaCha20-Poly1305 under scrypt(passphrase,
// "age-encryption.org/v1/scrypt" || salt, N, r = 8, p = 1). The payload key is
// HKDF-SHA256(file key, nonce, "payload"); chunk nonces are an 11-byte counter and a last-chunk
// flag (the STREAM construction, as in FrostKey's own FKF2). Base64 is the standard alphabet
// without padding, and is parsed strictly as the spec requires.

import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { deriveScrypt, checkCost } from "./kdf.ts";
import { concat } from "./bytes.ts";
import { openFileKey, openFileKeyPq, PQ_SHARE_BYTES, sealFileKey, sealFileKeyPq, type AgeKey } from "./age-keys.ts";
import type { ByteSource } from "./files.ts";

const enc = new TextEncoder();
const VERSION_LINE = "age-encryption.org/v1\n";
const MAGIC = enc.encode(VERSION_LINE);
const CHUNK = 64 * 1024;
const TAG = 16;
const NONCE = 16;
const MAX_HEADER = 256 * 1024; // room for 100 quantum-safe keys, 1.6 KB each
export const AGE_DEFAULT_LOG_N = 18; // what the age CLI uses: 256 MiB, about a second
export const AGE_MAX_LOG_N = 20; // 1 GiB; refuse files that ask for more
export const AGE_EXTENSION = ".age";

export const isAge = (head: Uint8Array): boolean => MAGIC.every((b, i) => head[i] === b);

// ---------- strict, unpadded standard base64 ----------
const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
export function b64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    const left = bytes.length - i;
    s += ALPHA[(n >> 18) & 63]! + ALPHA[(n >> 12) & 63]! + (left > 1 ? ALPHA[(n >> 6) & 63]! : "") + (left > 2 ? ALPHA[n & 63]! : "");
  }
  return s;
}
export function unb64(s: string): Uint8Array<ArrayBuffer> {
  if (s.length % 4 === 1 || /[^A-Za-z0-9+/]/.test(s)) throw new Error("age header is malformed");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let bits = 0, acc = 0, j = 0;
  for (const c of s) {
    acc = (acc << 6) | ALPHA.indexOf(c);
    bits += 6;
    if (bits >= 8) { bits -= 8; out[j++] = (acc >> bits) & 255; }
  }
  // non-canonical encodings (stray low bits) are rejected
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) throw new Error("age header is malformed");
  return out;
}

const rand = (n: number): Uint8Array<ArrayBuffer> => crypto.getRandomValues(new Uint8Array(n));
const scryptSalt = (salt: Uint8Array): Uint8Array<ArrayBuffer> => concat(enc.encode("age-encryption.org/v1/scrypt"), salt);
const headerKey = (fileKey: Uint8Array): Uint8Array => hkdf(sha256, fileKey, new Uint8Array(0), enc.encode("header"), 32);
const payloadKey = (fileKey: Uint8Array, nonce: Uint8Array): Uint8Array => hkdf(sha256, fileKey, nonce, enc.encode("payload"), 32);

function chunkNonce(counter: number, last: boolean): Uint8Array {
  const n = new Uint8Array(12);
  // 11-byte big-endian counter: high bits in bytes 3..6, low 32 bits in bytes 7..10
  new DataView(n.buffer).setUint32(3, Math.floor(counter / 2 ** 32));
  new DataView(n.buffer).setUint32(7, counter >>> 0);
  n[11] = last ? 1 : 0;
  return n;
}

/** Splits body text into 64-column lines; the last line is always shorter than 64 (possibly empty). */
function wrap(text: string): string {
  let out = "";
  for (let i = 0; i <= text.length; i += 64) out += `${text.slice(i, i + 64)}\n`;
  return out;
}

export interface AgeOptions { logN?: number }

/** What locks a file: a passphrase, or the public keys of everyone who may open it. */
export type AgeLock = string | { recipients: AgeKey[] };
/** What opens a file: a passphrase, or private keys, one of which has to fit. */
export type AgeSecret = string | { identities: AgeKey[] };

async function scryptStanza(fileKey: Uint8Array, password: string, opts: AgeOptions): Promise<string> {
  const logN = opts.logN ?? AGE_DEFAULT_LOG_N;
  if (!Number.isInteger(logN) || logN < 1 || logN > AGE_MAX_LOG_N) throw new RangeError("logN out of range");
  const salt = rand(16);
  const wrapKey = await deriveScrypt(password, scryptSalt(salt), logN);
  const body = chacha20poly1305(wrapKey, new Uint8Array(12)).encrypt(fileKey);
  wrapKey.fill(0);
  return `-> scrypt ${b64(salt)} ${logN}\n${wrap(b64(body))}`;
}

/** Yields an age file: header, then the payload chunk by chunk. */
export async function* encryptAge(src: ByteSource, lock: AgeLock, opts: AgeOptions = {}): AsyncGenerator<Uint8Array<ArrayBuffer>> {
  if (!lock) throw new Error("password is required");
  if (typeof lock !== "string" && lock.recipients.length === 0) throw new Error("an age public key is required");
  // whoever breaks X25519 one day would open the file through the older key
  if (typeof lock !== "string" && new Set(lock.recipients.map((r) => r.pq)).size > 1) throw new Error("quantum-safe and older age keys cannot open the same file");
  const fileKey = rand(16);
  let stanzas = "";
  if (typeof lock === "string") {
    stanzas = await scryptStanza(fileKey, lock, opts);
  } else {
    for (const recipient of lock.recipients) {
      const { share, body } = await (recipient.pq ? sealFileKeyPq : sealFileKey)(fileKey, recipient.bytes);
      stanzas += `-> ${recipient.pq ? "mlkem768x25519" : "X25519"} ${b64(share)}\n${wrap(b64(body))}`;
    }
  }
  const head = `${VERSION_LINE}${stanzas}---`;
  const mac = hmac(sha256, headerKey(fileKey), enc.encode(head));
  yield enc.encode(`${head} ${b64(mac)}\n`);

  const nonce = rand(NONCE);
  const key = payloadKey(fileKey, nonce);
  fileKey.fill(0);
  yield nonce;
  const total = src.size;
  if (total === 0) {
    yield chacha20poly1305(key, chunkNonce(0, true)).encrypt(new Uint8Array(0));
  } else {
    let counter = 0;
    // read in 1 MiB batches, encrypt in 64 KiB chunks; the last chunk may be full, never empty
    for (let off = 0; off < total;) {
      const batch = await src.read(off, Math.min(16 * CHUNK, total - off));
      const parts: Uint8Array[] = [];
      for (let i = 0; i < batch.length; i += CHUNK) {
        const piece = batch.subarray(i, i + CHUNK);
        parts.push(chacha20poly1305(key, chunkNonce(counter++, off + i + piece.length >= total)).encrypt(piece));
      }
      off += batch.length;
      yield concat(...parts);
    }
  }
  key.fill(0);
}

export interface OpenedAge {
  size: number;
  /** The scrypt work factor; null for a file locked with keys. */
  logN: number | null;
  /** Plaintext in order; fully consume it before trusting the result: truncation is caught at the end. */
  chunks(): AsyncGenerator<Uint8Array<ArrayBuffer>>;
}

interface Stanza { args: string[]; body: Uint8Array<ArrayBuffer> }

/** Compares two byte strings in time that depends only on their length. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function parseHeader(text: string): { stanzas: Stanza[]; macInput: string; mac: Uint8Array; length: number } {
  if (!text.startsWith(VERSION_LINE)) throw new Error("not an age file");
  let pos = VERSION_LINE.length;
  const line = (): string => {
    const end = text.indexOf("\n", pos);
    if (end < 0) throw new Error("age header is malformed");
    const l = text.slice(pos, end);
    pos = end + 1;
    return l;
  };
  const stanzas: Stanza[] = [];
  for (;;) {
    const start = pos;
    const l = line();
    if (l.startsWith("--- ")) {
      const mac = unb64(l.slice(4));
      if (mac.length !== 32) throw new Error("age header is malformed");
      return { stanzas, macInput: text.slice(0, start + 3), mac, length: pos };
    }
    if (!l.startsWith("-> ")) throw new Error("age header is malformed");
    const args = l.slice(3).split(" ");
    if (args.some((a) => a === "" || /[^\x21-\x7e]/.test(a))) throw new Error("age header is malformed");
    let bodyText = "";
    for (;;) {
      const b = line();
      if (b.length > 64) throw new Error("age header is malformed");
      bodyText += b;
      if (b.length < 64) break;
    }
    stanzas.push({ args, body: unb64(bodyText) });
  }
}

type Header = ReturnType<typeof parseHeader>;

async function readHeader(src: ByteSource): Promise<Header> {
  const raw = await src.read(0, Math.min(MAX_HEADER, src.size));
  if (!isAge(raw)) throw new Error("not an age file");
  const text = new TextDecoder("latin1").decode(raw);
  if (!text.includes("\n--- ")) throw new Error(src.size > MAX_HEADER ? "age header is malformed" : "file is truncated");
  return parseHeader(text);
}

/** Whether a file asks for a passphrase or for a private key. */
export async function ageLockedWith(src: ByteSource): Promise<"passphrase" | "keys"> {
  return (await readHeader(src)).stanzas.some((s) => s.args[0] === "scrypt") ? "passphrase" : "keys";
}

async function fileKeyFromPassword(stanzas: Stanza[], password: string): Promise<{ fileKey: Uint8Array; logN: number }> {
  const scrypts = stanzas.filter((s) => s.args[0] === "scrypt");
  if (scrypts.length === 0) throw new Error("this age file is encrypted to a key, not a passphrase");
  if (stanzas.length !== 1) throw new Error("age header is malformed"); // scrypt must be the only stanza
  const [, saltText, logText, ...extra] = scrypts[0]!.args;
  if (!saltText || !logText || extra.length || !/^[1-9][0-9]?$/.test(logText)) throw new Error("age header is malformed");
  const salt = unb64(saltText);
  const logN = Number(logText);
  if (salt.length !== 16 || scrypts[0]!.body.length !== 32) throw new Error("age header is malformed");
  if (logN > AGE_MAX_LOG_N) throw new Error(`age file needs too much memory (log2 N = ${logN})`);
  await checkCost({ id: "scrypt", logN });

  const wrapKey = await deriveScrypt(password, scryptSalt(salt), logN);
  try {
    return { fileKey: chacha20poly1305(wrapKey, new Uint8Array(12)).decrypt(scrypts[0]!.body), logN };
  } catch {
    throw new Error("wrong password or tampered file");
  } finally {
    wrapKey.fill(0);
  }
}

async function fileKeyFromKeys(stanzas: Stanza[], identities: AgeKey[]): Promise<Uint8Array> {
  if (stanzas.some((s) => s.args[0] === "scrypt")) throw new Error("this age file is encrypted with a password, not a key");
  // stanzas of other kinds (SSH keys, plugins) are for somebody else
  const mine = stanzas.filter((s) => s.args[0] === "X25519" || s.args[0] === "mlkem768x25519").map(({ args, body }) => {
    const pq = args[0] === "mlkem768x25519", share = args.length === 2 ? unb64(args[1]!) : null;
    if (share?.length !== (pq ? PQ_SHARE_BYTES : 32) || body.length !== 32) throw new Error("age header is malformed");
    return { pq, share, body };
  });
  for (const { pq, share, body } of mine) {
    for (const identity of identities) {
      if (identity.pq !== pq) continue;
      const fileKey = await (pq ? openFileKeyPq : openFileKey)(share, body, identity.bytes);
      if (fileKey) return fileKey;
    }
  }
  throw new Error("none of these keys opens this age file");
}

/** Checks the passphrase or key and the header MAC; the payload is decrypted lazily by `chunks()`. */
export async function openAge(src: ByteSource, secret: AgeSecret): Promise<OpenedAge> {
  if (!secret) throw new Error("password is required");
  if (typeof secret !== "string" && secret.identities.length === 0) throw new Error("an age private key is required");
  const { stanzas, macInput, mac, length } = await readHeader(src);
  const { fileKey, logN } = typeof secret === "string"
    ? await fileKeyFromPassword(stanzas, secret)
    : { fileKey: await fileKeyFromKeys(stanzas, secret.identities), logN: null };
  const expected = hmac(sha256, headerKey(fileKey), enc.encode(macInput));
  if (!constantTimeEqual(expected, mac)) throw new Error(typeof secret === "string" ? "wrong password or tampered file" : "file is truncated or tampered");

  const payloadStart = length + NONCE;
  const payloadLen = src.size - payloadStart;
  if (payloadLen < TAG) throw new Error("file is truncated");
  const nChunks = Math.ceil(payloadLen / (CHUNK + TAG));
  const lastLen = payloadLen - (nChunks - 1) * (CHUNK + TAG);
  if (lastLen < TAG) throw new Error("file is truncated or tampered");
  const nonce = await src.read(length, NONCE);
  const key = payloadKey(fileKey, nonce);
  fileKey.fill(0);

  return {
    size: payloadLen - nChunks * TAG,
    logN,
    async *chunks() {
      const BATCH = 16;
      for (let c = 0; c < nChunks; c += BATCH) {
        const off = payloadStart + c * (CHUNK + TAG);
        const data = await src.read(off, Math.min(BATCH * (CHUNK + TAG), src.size - off));
        const out: Uint8Array[] = [];
        for (let i = 0; i < BATCH && c + i < nChunks; i++) {
          const last = c + i === nChunks - 1;
          const ct = data.subarray(i * (CHUNK + TAG), (i + 1) * (CHUNK + TAG));
          let pt: Uint8Array;
          try {
            pt = chacha20poly1305(key, chunkNonce(c + i, last)).decrypt(ct);
          } catch {
            throw new Error("file is truncated or tampered");
          }
          // an empty final chunk is only allowed when the whole payload is empty
          if (last && pt.length === 0 && nChunks > 1) throw new Error("file is truncated or tampered");
          out.push(pt);
        }
        yield concat(...out);
      }
      key.fill(0);
    },
  };
}
