// Argon2 (RFC 9106, version 0x13): Argon2d, Argon2i and Argon2id in plain TypeScript.
// Verified against the RFC 9106 test vectors (see test/argon2.test.ts).
// FrostKey uses @noble/hashes in the app; this independent implementation is kept as a test
// reference, so the two can be checked against each other.
//
// Memory is one Uint32Array; every 64-bit word is a (low, high) pair of 32-bit integers, and a
// 1 KiB block is 256 such integers. Lanes are processed one after another, slice by slice, which
// gives the same result as the parallel schedule because a segment only references segments
// that are already finished.

import { blake2b, blake2bParts } from "./blake2b.ts";

export type Argon2Type = "argon2d" | "argon2i" | "argon2id";

export interface Argon2Params {
  /** memory in KiB (at least 8 × parallelism) */
  m: number;
  /** passes over memory */
  t: number;
  /** lanes */
  p: number;
  /** tag length in bytes */
  len?: number;
  type?: Argon2Type;
  secret?: Uint8Array;
  ad?: Uint8Array;
}

const TYPE_ID: Record<Argon2Type, number> = { argon2d: 0, argon2i: 1, argon2id: 2 };
const VERSION = 0x13;
const SYNC_POINTS = 4;
const WORDS = 256; // 32-bit integers per 1 KiB block

function le32(n: number): Uint8Array {
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}

/** Variable-length hash H' from RFC 9106 section 3.3. */
function hashLong(outLen: number, input: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const lenBytes = le32(outLen);
  if (outLen <= 64) return blake2bParts([lenBytes, ...input], outLen);
  const out = new Uint8Array(outLen);
  let vBlock = blake2bParts([lenBytes, ...input], 64);
  out.set(vBlock.subarray(0, 32), 0);
  let pos = 32;
  const r = Math.ceil(outLen / 32) - 2;
  for (let i = 1; i < r; i++) {
    vBlock = blake2b(vBlock, 64);
    out.set(vBlock.subarray(0, 32), pos);
    pos += 32;
  }
  out.set(blake2b(vBlock, outLen - 32 * r), pos);
  return out;
}

// ---- compression function G (RFC 9106 section 3.5) on lo/hi word pairs ----

const R = new Uint32Array(WORDS);
const Z = new Uint32Array(WORDS);

/** a = a + b + 2 * lo(a) * lo(b), all mod 2^64, on R/Z word pairs at word indices a, b (doubled). */
function fBlaMka(x: Uint32Array, a: number, b: number): void {
  const al = x[a]!, bl = x[b]!;
  // 2 * al * bl as a 64-bit number, split into 16-bit pieces to stay exact in doubles
  const a0 = al & 0xffff, a1 = al >>> 16, b0 = bl & 0xffff, b1 = bl >>> 16;
  const p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
  const mid = p01 + p10; // < 2^33
  let ml = p00 + (mid % 0x10000) * 0x10000; // low 32 bits + carries
  let mh = p11 + Math.floor(mid / 0x10000) + Math.floor(ml / 0x100000000);
  ml %= 0x100000000;
  // double it
  mh = mh * 2 + Math.floor((ml * 2) / 0x100000000);
  ml = (ml * 2) % 0x100000000;
  const lo = al + bl + ml;
  x[a + 1] = x[a + 1]! + x[b + 1]! + mh + Math.floor(lo / 0x100000000);
  x[a] = lo;
}

function GB(x: Uint32Array, a: number, b: number, c: number, d: number): void {
  let l: number, h: number;
  fBlaMka(x, a, b);
  l = x[d]! ^ x[a]!; h = x[d + 1]! ^ x[a + 1]!; x[d] = h; x[d + 1] = l; // rotr 32
  fBlaMka(x, c, d);
  l = x[b]! ^ x[c]!; h = x[b + 1]! ^ x[c + 1]!; x[b] = (l >>> 24) | (h << 8); x[b + 1] = (h >>> 24) | (l << 8); // rotr 24
  fBlaMka(x, a, b);
  l = x[d]! ^ x[a]!; h = x[d + 1]! ^ x[a + 1]!; x[d] = (l >>> 16) | (h << 16); x[d + 1] = (h >>> 16) | (l << 16); // rotr 16
  fBlaMka(x, c, d);
  l = x[b]! ^ x[c]!; h = x[b + 1]! ^ x[c + 1]!; x[b] = (h >>> 31) | (l << 1); x[b + 1] = (l >>> 31) | (h << 1); // rotr 63
}

/** Permutation P on 16 words given by their (doubled) indices. */
function P(x: Uint32Array, i: readonly number[]): void {
  GB(x, i[0]!, i[4]!, i[8]!, i[12]!);
  GB(x, i[1]!, i[5]!, i[9]!, i[13]!);
  GB(x, i[2]!, i[6]!, i[10]!, i[14]!);
  GB(x, i[3]!, i[7]!, i[11]!, i[15]!);
  GB(x, i[0]!, i[5]!, i[10]!, i[15]!);
  GB(x, i[1]!, i[6]!, i[11]!, i[12]!);
  GB(x, i[2]!, i[7]!, i[8]!, i[13]!);
  GB(x, i[3]!, i[4]!, i[9]!, i[14]!);
}

// Row r = 64-bit words 16r..16r+15; column c = words 2c, 2c+1, 2c+16, 2c+17, ..., 2c+112, 2c+113.
const ROWS = Array.from({ length: 8 }, (_, r) => Array.from({ length: 16 }, (_, k) => (16 * r + k) * 2));
const COLS = Array.from({ length: 8 }, (_, c) => Array.from({ length: 16 }, (_, k) => (2 * c + (k & 1) + 16 * (k >> 1)) * 2));

/** out = G(X, Y) (or out ^= G(X, Y) when xorInto). Blocks are given as word offsets into their arrays. */
function compress(mem: Uint32Array, out: number, x: Uint32Array, xo: number, y: Uint32Array, yo: number, xorInto: boolean): void {
  for (let i = 0; i < WORDS; i++) R[i] = x[xo + i]! ^ y[yo + i]!;
  Z.set(R);
  for (const row of ROWS) P(Z, row);
  for (const col of COLS) P(Z, col);
  if (xorInto) for (let i = 0; i < WORDS; i++) mem[out + i]! ^= Z[i]! ^ R[i]!;
  else for (let i = 0; i < WORDS; i++) mem[out + i] = Z[i]! ^ R[i]!;
}

const ZERO = new Uint32Array(WORDS);
const ADDR_IN = new Uint32Array(WORDS);
const ADDR_TMP = new Uint32Array(WORDS);
const ADDR = new Uint32Array(WORDS);

function nextAddresses(): void {
  // counter is word 6 (low half at index 12); it never exceeds 2^32 here
  ADDR_IN[12] = ADDR_IN[12]! + 1;
  compress(ADDR_TMP, 0, ZERO, 0, ADDR_IN, 0, false);
  compress(ADDR, 0, ZERO, 0, ADDR_TMP, 0, false);
}

export function argon2(password: Uint8Array, salt: Uint8Array, params: Argon2Params): Uint8Array<ArrayBuffer> {
  const { t, p, len = 32, type = "argon2id" } = params;
  const secret = params.secret ?? new Uint8Array(0);
  const ad = params.ad ?? new Uint8Array(0);
  if (!Number.isInteger(p) || p < 1 || p > 255) throw new RangeError("parallelism must be 1-255");
  if (!Number.isInteger(t) || t < 1) throw new RangeError("passes must be at least 1");
  if (!Number.isInteger(params.m) || params.m < 8 * p) throw new RangeError("memory must be at least 8 KiB per lane");
  if (len < 4) throw new RangeError("tag must be at least 4 bytes");
  if (salt.length < 8) throw new RangeError("salt must be at least 8 bytes");

  const y = TYPE_ID[type];
  const h0 = blake2bParts([
    le32(p), le32(len), le32(params.m), le32(t), le32(VERSION), le32(y),
    le32(password.length), password, le32(salt.length), salt,
    le32(secret.length), secret, le32(ad.length), ad,
  ], 64);

  const segLen = Math.floor(params.m / (SYNC_POINTS * p));
  const laneLen = segLen * SYNC_POINTS;
  const blocks = laneLen * p;
  const mem = new Uint32Array(blocks * WORDS);
  const view = new DataView(mem.buffer);

  const putBlock = (index: number, bytes: Uint8Array): void => {
    for (let i = 0; i < WORDS; i++) {
      const o = i * 4;
      mem[index * WORDS + i] = bytes[o]! | (bytes[o + 1]! << 8) | (bytes[o + 2]! << 16) | (bytes[o + 3]! << 24);
    }
  };
  for (let l = 0; l < p; l++) {
    putBlock(l * laneLen, hashLong(1024, [h0, le32(0), le32(l)]));
    putBlock(l * laneLen + 1, hashLong(1024, [h0, le32(1), le32(l)]));
  }

  for (let r = 0; r < t; r++) {
    for (let s = 0; s < SYNC_POINTS; s++) {
      for (let l = 0; l < p; l++) {
        const independent = type === "argon2i" || (type === "argon2id" && r === 0 && s < 2);
        if (independent) {
          ADDR_IN.fill(0);
          ADDR_IN[0] = r; ADDR_IN[2] = l; ADDR_IN[4] = s; ADDR_IN[6] = blocks; ADDR_IN[8] = t; ADDR_IN[10] = y;
        }
        let start = 0;
        if (r === 0 && s === 0) {
          start = 2;
          if (independent) nextAddresses();
        }
        for (let i = start; i < segLen; i++) {
          const col = s * segLen + i;
          const cur = l * laneLen + col;
          const prev = col === 0 ? l * laneLen + laneLen - 1 : cur - 1;

          let j1: number, j2: number;
          if (independent) {
            if (i % 128 === 0) nextAddresses();
            j1 = ADDR[(i % 128) * 2]!;
            j2 = ADDR[(i % 128) * 2 + 1]!;
          } else {
            j1 = mem[prev * WORDS]!;
            j2 = mem[prev * WORDS + 1]!;
          }

          const refLane = r === 0 && s === 0 ? l : j2 % p;
          const sameLane = refLane === l;
          let area: number;
          if (r === 0) area = sameLane ? s * segLen + i - 1 : s * segLen + (i === 0 ? -1 : 0);
          else area = sameLane ? laneLen - segLen + i - 1 : laneLen - segLen + (i === 0 ? -1 : 0);
          // x = j1^2 / 2^32, y = area * x / 2^32, both exact with split multiplication
          const x = mulHigh(j1, j1);
          const yv = mulHigh(area, x);
          const rel = area - 1 - yv;
          const startPos = r === 0 || s === SYNC_POINTS - 1 ? 0 : (s + 1) * segLen;
          const ref = refLane * laneLen + ((startPos + rel) % laneLen);

          compress(mem, cur * WORDS, mem, prev * WORDS, mem, ref * WORDS, r > 0);
        }
      }
    }
  }

  // final block: XOR of the last column
  const fin = new Uint32Array(WORDS);
  for (let l = 0; l < p; l++) {
    const o = (l * laneLen + laneLen - 1) * WORDS;
    for (let i = 0; i < WORDS; i++) fin[i]! ^= mem[o + i]!;
  }
  const finBytes = new Uint8Array(1024);
  const fv = new DataView(finBytes.buffer);
  for (let i = 0; i < WORDS; i++) fv.setUint32(i * 4, fin[i]!, true);
  void view;
  mem.fill(0);
  return hashLong(len, [finBytes]);
}

/** floor(a * b / 2^32) for 32-bit unsigned a, b, exactly. */
function mulHigh(a: number, b: number): number {
  const a0 = a & 0xffff, a1 = a >>> 16, b0 = b & 0xffff, b1 = b >>> 16;
  const p00 = a0 * b0, mid = a0 * b1 + a1 * b0, p11 = a1 * b1;
  // a*b = p11*2^32 + mid*2^16 + p00
  return p11 + Math.floor((mid + Math.floor(p00 / 0x10000)) / 0x10000);
}
