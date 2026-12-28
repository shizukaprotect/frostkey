// Native age keys: "age1…" (public, to encrypt to) and "AGE-SECRET-KEY-1…" (private, to decrypt with).
// Each is an X25519 key in Bech32 (BIP 173, without its length limit). For every public key, the
// file key is wrapped on its own:
//
//   -> X25519 <ephemeral public key, base64>
//   <file key, ChaCha20-Poly1305 with a zero nonce, base64>
//
// The wrapping key is HKDF-SHA256(X25519(ephemeral, recipient), salt = ephemeral public key ||
// recipient, "age-encryption.org/v1/X25519"). X25519 itself is the browser's (Web Crypto).
//
// Keys that quantum computers cannot break ("age1pq1…", "AGE-SECRET-KEY-PQ-1…") combine X25519 with
// ML-KEM-768 (mlkem.ts); a file stays closed as long as one of the two holds. The combination is X-Wing,
// used through HPKE (RFC 9180) as https://age-encryption.org/v1 defines it:
//
//   -> mlkem768x25519 <ML-KEM ciphertext || ephemeral X25519 public key, base64>
//   <file key, ChaCha20-Poly1305 under the HPKE key and nonce, base64>

import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { expand, extract, hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { concat } from "./bytes.ts";
import * as mlkem from "./mlkem.ts";

type Bytes = Uint8Array<ArrayBuffer>;
const PUBLIC = "age";
const PRIVATE = "age-secret-key-";
const PQ_PUBLIC = "age1pq";
const PQ_PRIVATE = "age-secret-key-pq-";
const INFO = new TextEncoder().encode("age-encryption.org/v1/X25519");
const MAX_KEYS = 100;

// ---------- Bech32 ----------
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function checksum(prefix: string, words: number[]): number {
  const codes = [...prefix].map((c) => c.charCodeAt(0));
  let state = 1;
  for (const word of [...codes.map((c) => c >> 5), 0, ...codes.map((c) => c & 31), ...words]) {
    const top = state >>> 25;
    state = ((state & 0x1ffffff) << 5) ^ word;
    [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((g, i) => { if ((top >> i) & 1) state ^= g; });
  }
  return state;
}

/** Regroups bits; null if what is left over at the end is not zero padding. */
function regroup(values: ArrayLike<number>, from: number, to: number, pad: boolean): number[] | null {
  const out: number[] = [];
  let bits = 0, held = 0;
  for (let i = 0; i < values.length; i++) {
    held = ((held << from) | values[i]!) & 0xfff;
    bits += from;
    while (bits >= to) { bits -= to; out.push((held >> bits) & ((1 << to) - 1)); }
  }
  const rest = held & ((1 << bits) - 1);
  if (pad) { if (bits > 0) out.push(rest << (to - bits)); } else if (bits >= from || rest !== 0) return null;
  return out;
}

export function bech32(prefix: string, data: Uint8Array): string {
  const words = regroup(data, 8, 5, true)!;
  const sum = checksum(prefix, [...words, 0, 0, 0, 0, 0, 0]) ^ 1;
  const all = [...words, ...[25, 20, 15, 10, 5, 0].map((shift) => (sum >>> shift) & 31)];
  return `${prefix}1${all.map((w) => CHARSET[w]).join("")}`;
}

export function unbech32(text: string): { prefix: string; data: Bytes } | null {
  const s = text.toLowerCase();
  if (text !== s && text !== text.toUpperCase()) return null; // mixed case
  const at = s.lastIndexOf("1");
  if (at < 1 || s.length - at < 7 || /[^\x21-\x7e]/.test(s)) return null;
  const prefix = s.slice(0, at);
  const words = [...s.slice(at + 1)].map((c) => CHARSET.indexOf(c));
  if (words.includes(-1) || checksum(prefix, words) !== 1) return null;
  const data = regroup(words.slice(0, -6), 5, 8, false);
  return data && { prefix, data: Uint8Array.from(data) };
}

// ---------- X25519 ----------
const BASE = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 9 : 0));
// PKCS #8 around a bare 32-byte key (RFC 8410); Web Crypto imports private keys in no shorter form.
const PKCS8 = Uint8Array.from([0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x6e, 4, 0x22, 4, 0x20]);

export async function x25519(secret: Uint8Array, point: Uint8Array): Promise<Bytes> {
  const wrapped = concat(PKCS8, secret);
  let shared: Bytes;
  try {
    const key = await crypto.subtle.importKey("pkcs8", wrapped, { name: "X25519" }, false, ["deriveBits"]);
    const peer = await crypto.subtle.importKey("raw", Uint8Array.from(point), { name: "X25519" }, false, []);
    shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: peer }, key, 256));
  } catch (e) {
    if ((e as Error).name === "NotSupportedError") {
      const lacking = new Error("this browser cannot use age keys: it lacks X25519");
      lacking.name = "NotSupportedError";
      throw lacking;
    }
    throw new Error("the age key is broken: it gives no shared secret");
  } finally {
    wrapped.fill(0);
  }
  // a point of tiny order gives zero for every private key
  if (shared.every((b) => b === 0)) throw new Error("the age key is broken: it gives no shared secret");
  return shared;
}

// ---------- keys as text ----------
export interface AgeKeyPair { recipient: string; identity: string }
/** A public or private key; `pq` if it also resists quantum computers. */
export interface AgeKey { pq: boolean; bytes: Bytes }

export async function newAgeKey(pq = false): Promise<AgeKeyPair> {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const pair = await ageKeyPair(secret, pq);
  secret.fill(0);
  return pair;
}

export async function ageKeyPair(secret: Uint8Array, pq = false): Promise<AgeKeyPair> {
  if (pq) return { recipient: bech32(PQ_PUBLIC, (await xwingKeys(secret)).recipient), identity: bech32(PQ_PRIVATE, secret).toUpperCase() };
  return { recipient: bech32(PUBLIC, await x25519(secret, BASE)), identity: bech32(PRIVATE, secret).toUpperCase() };
}

/** The text of a key file, as age-keygen writes it. */
export function keyFile(pair: AgeKeyPair, created = new Date()): string {
  return `# created: ${created.toISOString().slice(0, 19)}Z\n# public key: ${pair.recipient}\n${pair.identity}\n`;
}

/** Reads one key per line; empty lines and lines that start with # are skipped, as in age's key files. */
function parseKeys(text: string, kinds: Record<string, (data: Bytes) => AgeKey | null>, others: string[], wrong: string, what: string): AgeKey[] {
  const keys = new Map<string, AgeKey>();
  text.split(/\r\n|\r|\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const read = unbech32(line);
    if (read && others.includes(read.prefix)) throw new Error(wrong);
    const key = read && Object.hasOwn(kinds, read.prefix) ? kinds[read.prefix]!(read.data) : null;
    if (!key) throw new Error(`line ${i + 1} is not ${what}`);
    keys.set(line.toLowerCase(), key);
  });
  if (keys.size > MAX_KEYS) throw new Error(`more than ${MAX_KEYS} age keys`);
  return [...keys.values()];
}

const short = (pq: boolean) => (bytes: Bytes): AgeKey | null => (bytes.length === 32 ? { pq, bytes } : null);
const long = (bytes: Bytes): AgeKey | null =>
  (bytes.length === mlkem.PUBLIC_BYTES + 32 && mlkem.isPublicKey(bytes.subarray(0, mlkem.PUBLIC_BYTES)) ? { pq: true, bytes } : null);

export const parseRecipients = (text: string): AgeKey[] =>
  parseKeys(text, { [PUBLIC]: short(false), [PQ_PUBLIC]: long }, [PRIVATE, PQ_PRIVATE],
    "that is a private key: encrypting needs the public key (age1…)", "an age public key (age1…)");
export const parseIdentities = (text: string): AgeKey[] =>
  parseKeys(text, { [PRIVATE]: short(false), [PQ_PRIVATE]: short(true) }, [PUBLIC, PQ_PUBLIC],
    "that is a public key: decrypting needs the private key (AGE-SECRET-KEY-1…)", "an age private key (AGE-SECRET-KEY-1…)");

// ---------- file key ----------
const wrapKey = (shared: Uint8Array, share: Uint8Array, recipient: Uint8Array): Uint8Array =>
  hkdf(sha256, shared, concat(share, recipient), INFO, 32);

/** Wraps a file key for one public key. `share` goes into the header in the clear. */
export async function sealFileKey(fileKey: Uint8Array, recipient: Uint8Array): Promise<{ share: Bytes; body: Uint8Array }> {
  const ephemeral = crypto.getRandomValues(new Uint8Array(32));
  const share = await x25519(ephemeral, BASE);
  const shared = await x25519(ephemeral, recipient);
  ephemeral.fill(0);
  const key = wrapKey(shared, share, recipient);
  // the zero nonce is safe: the key is used once
  const body = chacha20poly1305(key, new Uint8Array(12)).encrypt(fileKey);
  key.fill(0);
  shared.fill(0);
  return { share, body };
}

/** The file key, or null if the stanza is for another key. */
export async function openFileKey(share: Uint8Array, body: Uint8Array, identity: Uint8Array): Promise<Uint8Array | null> {
  const recipient = await x25519(identity, BASE);
  const shared = await x25519(identity, share).catch(() => { throw new Error("age header is malformed"); }); // a share of tiny order
  const key = wrapKey(shared, share, recipient);
  shared.fill(0);
  try {
    return chacha20poly1305(key, new Uint8Array(12)).decrypt(body);
  } catch {
    return null;
  } finally {
    key.fill(0);
  }
}

// ---------- file key, quantum-safe ----------
const ascii = (text: string): Bytes => Uint8Array.from(text, (c) => c.charCodeAt(0));
const EMPTY = new Uint8Array(0);
const XWING_LABEL = ascii("\\.//^\\");
const PQ_INFO = ascii("age-encryption.org/mlkem768x25519");
export const PQ_SHARE_BYTES = mlkem.CIPHER_BYTES + 32;

async function xwingKeys(identity: Uint8Array): Promise<{ lattice: mlkem.PrivateKey; curve: Bytes; recipient: Bytes }> {
  const seeds = shake256(identity, { dkLen: 96 });
  const lattice = mlkem.keyPair(seeds.subarray(0, 64)), curve = Uint8Array.from(seeds.subarray(64));
  seeds.fill(0);
  return { lattice, curve, recipient: concat(lattice.publicKey, await x25519(curve, BASE)) };
}

/** HPKE's key schedule for this one combination: MLKEM768-X25519, HKDF-SHA256, ChaCha20-Poly1305, no PSK. */
function hpke(shared: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
  const suite = concat(ascii("HPKE"), Uint8Array.of(0x64, 0x7a, 0, 1, 0, 3));
  const label = (name: string, data: Uint8Array): Bytes => concat(ascii("HPKE-v1"), suite, ascii(name), data);
  const context = concat(Uint8Array.of(0), extract(sha256, label("psk_id_hash", EMPTY), EMPTY), extract(sha256, label("info_hash", PQ_INFO), EMPTY));
  const secret = extract(sha256, label("secret", EMPTY), shared);
  const derive = (name: string, length: number): Uint8Array => expand(sha256, secret, concat(Uint8Array.of(0, length), label(name, context)), length);
  return { key: derive("key", 32), nonce: derive("base_nonce", 12) };
}

/** Both secrets count, and so do the X25519 values: whoever breaks only one of the two learns nothing. */
function combine(lattice: Uint8Array, curve: Uint8Array, share: Uint8Array, recipient: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
  const shared = sha3_256(concat(lattice, curve, share.subarray(mlkem.CIPHER_BYTES), recipient.subarray(mlkem.PUBLIC_BYTES), XWING_LABEL));
  lattice.fill(0);
  curve.fill(0);
  const out = hpke(shared);
  shared.fill(0);
  return out;
}

export async function sealFileKeyPq(fileKey: Uint8Array, recipient: Uint8Array): Promise<{ share: Bytes; body: Uint8Array }> {
  const message = crypto.getRandomValues(new Uint8Array(32)), ephemeral = crypto.getRandomValues(new Uint8Array(32));
  const { secret, ciphertext } = mlkem.encapsulate(recipient.subarray(0, mlkem.PUBLIC_BYTES), message);
  const share = concat(ciphertext, await x25519(ephemeral, BASE));
  const { key, nonce } = combine(secret, await x25519(ephemeral, recipient.subarray(mlkem.PUBLIC_BYTES)), share, recipient);
  message.fill(0);
  ephemeral.fill(0);
  const body = chacha20poly1305(key, nonce).encrypt(fileKey);
  key.fill(0);
  return { share, body };
}

/** The file key, or null if the stanza is for another key. */
export async function openFileKeyPq(share: Uint8Array, body: Uint8Array, identity: Uint8Array): Promise<Uint8Array | null> {
  const { lattice, curve, recipient } = await xwingKeys(identity);
  const point = await x25519(curve, share.subarray(mlkem.CIPHER_BYTES)).catch(() => { throw new Error("age header is malformed"); });
  const { key, nonce } = combine(mlkem.decapsulate(lattice, share.subarray(0, mlkem.CIPHER_BYTES)), point, share, recipient);
  curve.fill(0);
  try {
    return chacha20poly1305(key, nonce).decrypt(body);
  } catch {
    return null;
  } finally {
    key.fill(0);
  }
}
