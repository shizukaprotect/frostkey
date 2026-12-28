// Key derivation: password -> AES-256-GCM key.
// Argon2id comes from @noble/hashes (audited, dependency-free); see test/argon2.test.ts for the
// RFC 9106 vectors and a cross-check against an independent implementation.
// New payloads use Argon2id with the OWASP-recommended settings (19 MiB, 2 passes, 1 lane);
// PBKDF2 stays available for the legacy formats. The choice and its parameters are written into
// every payload header (9 bytes), so old data keeps decrypting when the defaults change.

import { argon2d, argon2id } from "@noble/hashes/argon2.js";
import { scrypt } from "@noble/hashes/scrypt.js";

export type Kdf =
  | { id: "pbkdf2"; iterations: number }
  | { id: "argon2id"; m: number; t: number; p: number };

export const DEFAULT_KDF: Kdf = { id: "argon2id", m: 19_456, t: 2, p: 1 };
export const KDF_BYTES = 9;

/** Bounds enforced when decrypting, so a crafted header cannot make the browser hang or run out of memory. */
export const LIMITS = {
  pbkdf2: { min: 100_000, max: 10_000_000 },
  argon2id: { mMin: 8_192, mMax: 262_144, tMax: 10, pMax: 8 },
} as const;

export type Argon2Fn = (password: Uint8Array, salt: Uint8Array, params: { m: number; t: number; p: number }, type?: "argon2d" | "argon2id") => Promise<Uint8Array>;

// Runs on the calling thread by default; the app swaps in a Web Worker so the page stays responsive.
export const argon2Sync = (password: Uint8Array, salt: Uint8Array, params: { m: number; t: number; p: number }, type = "argon2id"): Uint8Array =>
  (type === "argon2d" ? argon2d : argon2id)(password, salt, { t: params.t, m: params.m, p: params.p, dkLen: 32, maxmem: 2 ** 31 });
let argon2Impl: Argon2Fn = async (password, salt, params, type) => argon2Sync(password, salt, params, type);

export function useArgon2(fn: Argon2Fn): void {
  argon2Impl = fn;
}

// scrypt with r = 8, p = 1 (the parameters age uses). Like Argon2id it can run in a worker.
export type ScryptFn = (password: Uint8Array, salt: Uint8Array, logN: number, length: number) => Promise<Uint8Array>;
export const scryptSync = (password: Uint8Array, salt: Uint8Array, logN: number, length = 32): Uint8Array =>
  scrypt(password, salt, { N: 2 ** logN, r: 8, p: 1, dkLen: length, maxmem: 128 * 8 * 2 ** logN + 1024 * 1024 });
let scryptImpl: ScryptFn = async (password, salt, logN, length) => scryptSync(password, salt, logN, length);
export function useScrypt(fn: ScryptFn): void {
  scryptImpl = fn;
}
// ---------- cost guard ----------
// A file or payload chooses its own key-derivation settings. The limits above keep them bounded,
// but the upper end (1 GiB of scrypt memory, 256 MiB x 10 Argon2id passes) can still freeze or
// crash a phone tab. Before deriving a key with settings well above what FrostKey itself writes,
// decryption asks this guard; the app shows a confirmation, tests and Node allow everything.
export type CostSettings = Kdf | { id: "scrypt"; logN: number };
export type CostGuard = (settings: CostSettings) => boolean | Promise<boolean>;
let costGuard: CostGuard = () => true;
export function useCostGuard(fn: CostGuard): void {
  costGuard = fn;
}
/** True when the settings cost clearly more than FrostKey's own defaults. */
export function isHeavy(k: CostSettings): boolean {
  if (k.id === "scrypt") return k.logN > 18; // age CLI default, 256 MiB
  if (k.id === "pbkdf2") return k.iterations > 2_000_000;
  return k.m > 65_536 || k.t > 4 || k.m * k.t > 4 * 65_536; // above 64 MiB or four passes
}
/** Throws a "cancelled" error when the settings are heavy and the guard says no. */
export async function checkCost(k: CostSettings): Promise<void> {
  if (isHeavy(k) && !(await costGuard(k))) throw new Error("cancelled: the key-derivation settings are too heavy");
}

export async function deriveScrypt(password: string, salt: Uint8Array, logN: number, length = 32): Promise<Uint8Array> {
  const pw = new TextEncoder().encode(password);
  try {
    return new Uint8Array(await scryptImpl(pw, salt, logN, length));
  } catch {
    throw new Error("key derivation failed");
  } finally {
    pw.fill(0);
  }
}

/** Argon2id through whatever implementation the app installed (see `useArgon2`), for the self-test. */
export const deriveArgon2 = (password: Uint8Array, salt: Uint8Array, params: { m: number; t: number; p: number }, type: "argon2d" | "argon2id" = "argon2id"): Promise<Uint8Array> =>
  argon2Impl(password, salt, params, type);

export function encodeKdf(kdf: Kdf): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(KDF_BYTES);
  const v = new DataView(out.buffer);
  if (kdf.id === "pbkdf2") {
    out[0] = 1;
    v.setUint32(1, kdf.iterations);
  } else {
    out[0] = 2;
    v.setUint32(1, kdf.m);
    v.setUint16(5, kdf.t);
    v.setUint16(7, kdf.p);
  }
  return out;
}

export function decodeKdf(bytes: Uint8Array): Kdf {
  if (bytes.length < KDF_BYTES) throw new Error("unsupported key-derivation settings");
  const v = new DataView(bytes.buffer, bytes.byteOffset, KDF_BYTES);
  if (bytes[0] === 1) {
    const iterations = v.getUint32(1);
    if (iterations < LIMITS.pbkdf2.min || iterations > LIMITS.pbkdf2.max) throw new Error("unsupported key-derivation settings");
    return { id: "pbkdf2", iterations };
  }
  if (bytes[0] === 2) {
    const m = v.getUint32(1), t = v.getUint16(5), p = v.getUint16(7);
    const L = LIMITS.argon2id;
    if (m < L.mMin || m > L.mMax || t < 1 || t > L.tMax || p < 1 || p > L.pMax || m < 8 * p) {
      throw new Error("unsupported key-derivation settings");
    }
    return { id: "argon2id", m, t, p };
  }
  throw new Error("unsupported key-derivation settings");
}

export function describeKdf(kdf: Kdf): string {
  return kdf.id === "pbkdf2"
    ? `PBKDF2-SHA256, ${kdf.iterations.toLocaleString("en-US")} iterations`
    : `Argon2id, ${Math.round(kdf.m / 1024)} MiB, ${kdf.t} passes`;
}

export async function deriveAesKey(password: string, salt: Uint8Array<ArrayBuffer>, kdf: Kdf): Promise<CryptoKey> {
  if (!password) throw new Error("password is required");
  const pw = new TextEncoder().encode(password);
  if (kdf.id === "pbkdf2") {
    const base = await crypto.subtle.importKey("raw", pw, "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: kdf.iterations },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
    );
  }
  const raw = new Uint8Array(await argon2Impl(pw, salt, kdf));
  pw.fill(0);
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  raw.fill(0);
  return key;
}
