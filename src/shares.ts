// Splits a short secret, such as an age private key, into parts of which any `needed` open it again.
//
// The secret is locked with ChaCha20-Poly1305 under a random 256-bit key that is used only once, and
// that key is shared with Shamir's scheme over GF(2^8): for each byte, a random polynomial of degree
// needed - 1 whose value at 0 is the byte; part x holds the values at x. Fewer parts say nothing
// about the key. Every part also carries the locked secret, so parts that were altered or do not
// belong together are noticed instead of giving a wrong secret.
//
// A part is written in Bech32 (its checksum catches typing mistakes) with the prefix "frostkey-part-":
//
//   version (1) | needed | x | value of the polynomials at x, 32 bytes | locked secret
//
// The first two bytes are authenticated with the secret.

import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { bech32, unbech32 } from "./age-keys.ts";
import { concat } from "./bytes.ts";

type Bytes = Uint8Array<ArrayBuffer>;
const PREFIX = "frostkey-part-";
const VERSION = 1;
const KEY = 32;
const HEAD = 3;
const TAG = 16;
const ZERO = new Uint8Array(12); // the key is never used a second time

export const MAX_PARTS = 16;
export const MAX_SECRET = 4096;

/** Multiplies in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, without tables or branches that depend on the values. */
export function times(a: number, b: number): number {
  let product = 0;
  for (let bit = 7; bit >= 0; bit--) {
    product = (product << 1) ^ (-(product >> 7) & 0x11b);
    product ^= -((b >> bit) & 1) & a;
  }
  return product;
}
/** a^254, which is 1 / a. */
function inverse(a: number): number {
  let out = 1, square = a;
  for (let i = 0; i < 7; i++) { square = times(square, square); out = times(out, square); }
  return out;
}

export function splitSecret(secret: Uint8Array, needed: number, total: number): string[] {
  if (!Number.isInteger(needed) || !Number.isInteger(total) || needed < 2 || needed > total || total > MAX_PARTS) throw new RangeError("bad number of parts");
  if (secret.length === 0) throw new Error("nothing to split");
  if (secret.length > MAX_SECRET) throw new Error("the secret is too long to split (limit 4096 bytes)");
  const random = crypto.getRandomValues(new Uint8Array(KEY * needed)); // the key, then the other coefficients
  const head = Uint8Array.of(VERSION, needed);
  const locked = chacha20poly1305(random.subarray(0, KEY), ZERO, head).encrypt(secret);
  const parts: string[] = [];
  for (let x = 1; x <= total; x++) {
    const share = new Uint8Array(KEY);
    for (let i = 0; i < KEY; i++) {
      let y = 0;
      for (let power = needed - 1; power >= 0; power--) y = times(y, x) ^ random[power * KEY + i]!;
      share[i] = y;
    }
    parts.push(bech32(PREFIX, concat(head, Uint8Array.of(x), share, locked)));
  }
  random.fill(0);
  return parts;
}

interface Part { needed: number; x: number; share: Bytes; locked: Bytes }

/** Reads parts from any text: notes in lines that start with # are skipped, and a part may be wrapped over lines. */
function readParts(text: string): Part[] {
  const words = text.replace(/^\s*#.*$/gm, "").replace(/\s+/g, "").split(/(?=frostkey-part-1)/i).filter(Boolean);
  return words.map((word) => {
    const read = word.length <= 8 * MAX_SECRET ? unbech32(word) : null;
    if (!read || read.prefix !== PREFIX) throw new Error("this is not a FrostKey part, or it has a typing mistake");
    const d = read.data;
    if (d[0] !== VERSION) throw new Error("this part was made by a newer FrostKey");
    if (d.length <= HEAD + KEY + TAG || d[1]! < 2 || d[1]! > MAX_PARTS || d[2]! < 1 || d[2]! > MAX_PARTS) throw new Error("this is not a FrostKey part, or it has a typing mistake");
    return { needed: d[1]!, x: d[2]!, share: d.slice(HEAD, HEAD + KEY), locked: d.slice(HEAD + KEY) };
  });
}
const equal = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((v, i) => v === b[i]);

/** Opens the secret, or says how many parts are still missing. */
export function combineParts(text: string): { secret: Bytes } | { have: number; needed: number } {
  const parts = readParts(text);
  const first = parts[0];
  if (!first) throw new Error("no parts given");
  const byX = new Map<number, Part>();
  for (const part of parts) {
    if (part.needed !== first.needed || !equal(part.locked, first.locked)) throw new Error("these parts come from different secrets");
    const same = byX.get(part.x);
    if (same && !equal(same.share, part.share)) throw new Error("one of these parts was altered");
    byX.set(part.x, part);
  }
  const { needed } = first;
  if (byX.size < needed) return { have: byX.size, needed };
  const used = [...byX.values()].slice(0, needed);
  const key = new Uint8Array(KEY);
  for (const a of used) {
    // Lagrange's formula at 0; subtraction is the same as addition here
    let weight = 1;
    for (const b of used) if (b !== a) weight = times(weight, times(b.x, inverse(a.x ^ b.x)));
    for (let i = 0; i < KEY; i++) key[i] = key[i]! ^ times(a.share[i]!, weight);
  }
  try {
    return { secret: Uint8Array.from(chacha20poly1305(key, ZERO, Uint8Array.of(VERSION, needed)).decrypt(first.locked)) };
  } catch {
    throw new Error("one of these parts was altered");
  } finally {
    key.fill(0);
  }
}
