// Native age keys: "age1…" (public, to encrypt to) and "AGE-SECRET-KEY-1…" (private, to decrypt with).
// Each is an X25519 key in Bech32 (BIP 173, without its length limit). For every public key, the
// file key is wrapped on its own:
//
//   -> X25519 <ephemeral public key, base64>
//   <file key, ChaCha20-Poly1305 with a zero nonce, base64>
//
// The wrapping key is HKDF-SHA256(X25519(ephemeral, recipient), salt = ephemeral public key ||
// recipient, "age-encryption.org/v1/X25519"). X25519 itself is the browser's (Web Crypto).

import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat } from "./bytes.ts";

type Bytes = Uint8Array<ArrayBuffer>;
const PUBLIC = "age";
const PRIVATE = "age-secret-key-";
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

export async function newAgeKey(): Promise<AgeKeyPair> {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const pair = await ageKeyPair(secret);
  secret.fill(0);
  return pair;
}

export async function ageKeyPair(secret: Uint8Array): Promise<AgeKeyPair> {
  return { recipient: bech32(PUBLIC, await x25519(secret, BASE)), identity: bech32(PRIVATE, secret).toUpperCase() };
}

/** The text of a key file, as age-keygen writes it. */
export function keyFile(pair: AgeKeyPair, created = new Date()): string {
  return `# created: ${created.toISOString().slice(0, 19)}Z\n# public key: ${pair.recipient}\n${pair.identity}\n`;
}

/** Reads one key per line; empty lines and lines that start with # are skipped, as in age's key files. */
function parseKeys(text: string, prefix: string, other: string, wrong: string, what: string): Bytes[] {
  const keys = new Map<string, Bytes>();
  text.split(/\r\n|\r|\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const key = unbech32(line);
    if (key?.prefix === other) throw new Error(wrong);
    if (key?.prefix !== prefix || key.data.length !== 32) throw new Error(`line ${i + 1} is not ${what}`);
    keys.set(line.toLowerCase(), key.data);
  });
  if (keys.size > MAX_KEYS) throw new Error(`more than ${MAX_KEYS} age keys`);
  return [...keys.values()];
}

export const parseRecipients = (text: string): Bytes[] =>
  parseKeys(text, PUBLIC, PRIVATE, "that is a private key: encrypting needs the public key (age1…)", "an age public key (age1…)");
export const parseIdentities = (text: string): Bytes[] =>
  parseKeys(text, PRIVATE, PUBLIC, "that is a public key: decrypting needs the private key (AGE-SECRET-KEY-1…)", "an age private key (AGE-SECRET-KEY-1…)");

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
