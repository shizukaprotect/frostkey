// ML-KEM-768 (FIPS 203): a key encapsulation that quantum computers are not known to break. Browsers do not
// offer it everywhere yet. FrostKey uses it only together with X25519 (age-keys.ts), so a file is never less safe
// than with X25519 alone, even if something here were wrong.
//
// Polynomials have 256 coefficients modulo q = 3329. Names follow the standard. Secret values never choose a branch
// or an index; JavaScript gives no stronger promise about timing than that.

import { sha3_256, sha3_512, shake128, shake256 } from "@noble/hashes/sha3.js";
import { concat } from "./bytes.ts";

type Bytes = Uint8Array<ArrayBuffer>;
type Poly = Uint16Array;

const N = 256, Q = 3329, K = 3;
const DU = 10, DV = 4;
const POLY = 384; // bytes of a polynomial with 12 bits per coefficient
export const PUBLIC_BYTES = K * POLY + 32;
export const CIPHER_BYTES = 32 * (K * DU + DV);

// ---------- arithmetic ----------
// A division whose time depends on the operand has leaked Kyber keys before, so this multiplies. The small addition
// keeps exact multiples of q from being rounded down; it is right for 0 <= a < 10^8, and all values here are smaller.
const INVERSE = 1 / Q + 1e-12;
const quotient = (a: number): number => Math.floor(a * INVERSE);
const mod = (a: number): number => a - Q * quotient(a);

/** 17^(the 7 bits of i, reversed): the powers that the transform needs, in its order. */
const ZETA = Uint16Array.from({ length: 128 }, (_, i) => {
  let power = 0;
  for (let bit = 0; bit < 7; bit++) power |= ((i >> bit) & 1) << (6 - bit);
  let value = 1;
  for (; power > 0; power--) value = (value * 17) % Q;
  return value;
});

function ntt(f: Poly): Poly {
  let next = 1;
  for (let half = 128; half >= 2; half /= 2) {
    for (let start = 0; start < N; start += 2 * half) {
      const zeta = ZETA[next++]!;
      for (let j = start; j < start + half; j++) {
        const t = mod(zeta * f[j + half]!);
        f[j + half] = mod(f[j]! + Q - t);
        f[j] = mod(f[j]! + t);
      }
    }
  }
  return f;
}

function inverseNtt(f: Poly): Poly {
  let next = 127;
  for (let half = 2; half <= 128; half *= 2) {
    for (let start = 0; start < N; start += 2 * half) {
      const zeta = ZETA[next--]!;
      for (let j = start; j < start + half; j++) {
        const t = f[j]!;
        f[j] = mod(t + f[j + half]!);
        f[j + half] = mod(zeta * (f[j + half]! + Q - t));
      }
    }
  }
  return f.map((x) => mod(x * 3303)); // 3303 = 1/128
}

/** Adds the product of two transformed polynomials to `sum`. */
function addProduct(sum: Poly, a: Poly, b: Poly): void {
  for (let i = 0; i < N; i += 2) {
    const zeta = ZETA[64 + (i >> 2)]!;
    const gamma = i & 2 ? Q - zeta : zeta;
    const a0 = a[i]!, a1 = a[i + 1]!, b0 = b[i]!, b1 = b[i + 1]!;
    sum[i] = mod(sum[i]! + a0 * b0 + mod(a1 * b1) * gamma);
    sum[i + 1] = mod(sum[i + 1]! + a0 * b1 + a1 * b0);
  }
}

const add = (a: Poly, b: Poly): Poly => a.map((x, i) => mod(x + b[i]!));
const subtract = (a: Poly, b: Poly): Poly => a.map((x, i) => mod(x + Q - b[i]!));
const compress = (f: Poly, bits: number): Poly => f.map((x) => quotient((x << bits) + 1664) & ((1 << bits) - 1));
const expand = (f: Poly, bits: number): Poly => f.map((x) => (x * Q + (1 << (bits - 1))) >> bits);

// ---------- bytes ----------
function pack(f: Poly, bits: number): Bytes {
  const out = new Uint8Array(32 * bits);
  let held = 0, count = 0, at = 0;
  for (const x of f) {
    held |= x << count;
    count += bits;
    for (; count >= 8; count -= 8, held >>>= 8) out[at++] = held & 255;
  }
  return out;
}

function unpack(bytes: Uint8Array, bits: number): Poly {
  const f = new Uint16Array(N);
  let held = 0, count = 0, at = 0;
  for (const byte of bytes) {
    held |= byte << count;
    count += 8;
    for (; count >= bits; count -= bits, held >>>= bits) f[at++] = held & ((1 << bits) - 1);
  }
  return f;
}

const slices = (bytes: Uint8Array, size: number): Uint8Array[] => Array.from({ length: K }, (_, i) => bytes.subarray(i * size, (i + 1) * size));

// ---------- sampling ----------
/** One entry of the public matrix: numbers below q, taken from a hash 12 bits at a time. */
function uniform(rho: Uint8Array, column: number, row: number): Poly {
  const seed = concat(rho, Uint8Array.of(column, row));
  for (let length = 672; ; length *= 2) { // 672 bytes are almost always enough
    const stream = shake128(seed, { dkLen: length });
    const f = new Uint16Array(N);
    let count = 0;
    for (let i = 0; i < length && count < N; i += 3) {
      const first = stream[i]! | ((stream[i + 1]! & 15) << 8), second = (stream[i + 1]! >> 4) | (stream[i + 2]! << 4);
      if (first < Q) f[count++] = first;
      if (second < Q && count < N) f[count++] = second;
    }
    if (count === N) return f;
  }
}

/** Small numbers between -2 and 2: the difference of two pairs of bits. */
function small(seed: Uint8Array, counter: number): Poly {
  const pairs = unpack(shake256(concat(seed, Uint8Array.of(counter)), { dkLen: 128 }), 4);
  return pairs.map((x) => mod((x & 1) + ((x >> 1) & 1) + Q - ((x >> 2) & 1) - (x >> 3)));
}
const smalls = (seed: Uint8Array, from: number): Poly[] => Array.from({ length: K }, (_, i) => small(seed, from + i));

// ---------- the scheme ----------
export interface PrivateKey { publicKey: Bytes; s: Poly[]; z: Bytes }

/** The key pair of a 64-byte seed (d || z). */
export function keyPair(seed: Uint8Array): PrivateKey {
  if (seed.length !== 64) throw new RangeError("the seed must have 64 bytes");
  const g = sha3_512(concat(seed.subarray(0, 32), Uint8Array.of(K)));
  const rho = g.subarray(0, 32), sigma = g.subarray(32);
  const s = smalls(sigma, 0).map(ntt), e = smalls(sigma, K).map(ntt);
  const t = e.map((sum, row) => {
    s.forEach((sj, column) => addProduct(sum, uniform(rho, column, row), sj));
    return sum;
  });
  return { publicKey: concat(...t.map((f) => pack(f, 12)), rho), s, z: Uint8Array.from(seed.subarray(32)) };
}

function encrypt(publicKey: Uint8Array, message: Uint8Array, coins: Uint8Array): Bytes {
  const t = slices(publicKey, POLY).map((b) => unpack(b, 12)), rho = publicKey.subarray(K * POLY);
  const y = smalls(coins, 0).map(ntt), e1 = smalls(coins, K), e2 = small(coins, 2 * K);
  const u = e1.map((error, row) => {
    const sum = new Uint16Array(N);
    y.forEach((yj, column) => addProduct(sum, uniform(rho, row, column), yj));
    return pack(compress(add(inverseNtt(sum), error), DU), DU);
  });
  const sum = new Uint16Array(N);
  t.forEach((ti, i) => addProduct(sum, ti, y[i]!));
  const v = add(add(inverseNtt(sum), e2), expand(unpack(message, 1), 1));
  return concat(...u, pack(compress(v, DV), DV));
}

/** Whether these bytes can be a public key: the right length, and every number below q. */
export const isPublicKey = (bytes: Uint8Array): boolean =>
  bytes.length === PUBLIC_BYTES && slices(bytes, POLY).every((b) => unpack(b, 12).every((x) => x < Q));

/** A shared secret and the ciphertext that gives it to the owner of the key. `message` is 32 random bytes. */
export function encapsulate(publicKey: Uint8Array, message: Uint8Array): { secret: Bytes; ciphertext: Bytes } {
  if (!isPublicKey(publicKey) || message.length !== 32) throw new RangeError("not an ML-KEM-768 public key");
  const g = sha3_512(concat(message, sha3_256(publicKey)));
  return { secret: Uint8Array.from(g.subarray(0, 32)), ciphertext: encrypt(publicKey, message, g.subarray(32)) };
}

/** The shared secret. For a forged ciphertext it is a random-looking value and not an error, as the standard asks. */
export function decapsulate({ publicKey, s, z }: PrivateKey, ciphertext: Uint8Array): Bytes {
  if (ciphertext.length !== CIPHER_BYTES) throw new RangeError("not an ML-KEM-768 ciphertext");
  const u = slices(ciphertext, 32 * DU).map((b) => ntt(expand(unpack(b, DU), DU)));
  const v = expand(unpack(ciphertext.subarray(K * 32 * DU), DV), DV);
  const sum = new Uint16Array(N);
  s.forEach((si, i) => addProduct(sum, si, u[i]!));
  const message = pack(compress(subtract(v, inverseNtt(sum)), 1), 1);
  const g = sha3_512(concat(message, sha3_256(publicKey)));
  const again = encrypt(publicKey, message, g.subarray(32)), refusal = shake256(concat(z, ciphertext), { dkLen: 32 });
  let difference = 0;
  for (let i = 0; i < CIPHER_BYTES; i++) difference |= again[i]! ^ ciphertext[i]!;
  const keep = (difference - 1) >> 8; // all ones if nothing differs, else zero
  return Uint8Array.from(refusal, (r, i) => (g[i]! & keep) | (r & ~keep));
}
