// Public keys: reading them (PEM, PKCS#1, X.509 certificates, JWK, JWKS) and looking for known
// mistakes in them. JWT verification and the key check tab share this file, so a key that one of
// them refuses cannot pass in the other.
//
// The checks work on the numbers inside the key, not through Web Crypto: a browser only says that
// it will not import a bad key, never why. They find known problems. They cannot show that a key is
// safe, because a public key does not tell how its private half was made or who has seen it.

import { fromBase64, strictBase64Url, toBase64Url, toHex } from "./bytes.ts";

export type Jwk = JsonWebKey & { kid?: string };

export type ParsedKey =
  | { kind: "secret"; bytes: Uint8Array<ArrayBuffer> }
  | { kind: "spki"; der: Uint8Array<ArrayBuffer> }
  | { kind: "jwk"; jwk: Jwk };

// ---------- minimal DER: just enough for public keys and X.509 certificates ----------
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
export interface Tlv { tag: number; start: number; end: number }
/** Reads one TLV at `pos`: returns its tag, where its content starts and where it ends. */
export function tlv(buf: Uint8Array, pos: number, limit = buf.length): Tlv {
  if (pos + 2 > limit) throw new Error("the key or certificate is malformed");
  const tag = buf[pos]!;
  let len = buf[pos + 1]!;
  let start = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || start + n > limit) throw new Error("the key or certificate is malformed");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start + i]!;
    start += n;
    // DER has one spelling per length; a second one would give the same key another fingerprint
    if (derLength(len).length !== n + 1) throw new Error("the key or certificate is malformed");
  }
  if (start + len > limit) throw new Error("the key or certificate is malformed");
  return { tag, start, end: start + len };
}
/** The elements of a SEQUENCE that must fill `buf` from `pos` to `end` exactly. */
function elements(buf: Uint8Array, pos: number, end: number): Tlv[] {
  const seq = tlv(buf, pos, end);
  if (seq.tag !== 0x30 || seq.end !== end) throw new Error("the key or certificate is malformed");
  const out: Tlv[] = [];
  for (let p = seq.start; p < seq.end; p = out.at(-1)!.end) out.push(tlv(buf, p, seq.end));
  return out;
}
/** The same for a SEQUENCE of exactly two elements with these tags. */
function pair(buf: Uint8Array, pos: number, end: number, tag1: number, tag2: number): [Tlv, Tlv] {
  const [a, b, ...more] = elements(buf, pos, end);
  if (a?.tag !== tag1 || b?.tag !== tag2 || more.length) throw new Error("the key or certificate is malformed");
  return [a, b];
}

const RSA_OID = "2a864886f70d010101", RSA_PSS_OID = "2a864886f70d01010a", EC_OID = "2a8648ce3d0201";
const OKP_OIDS: Record<string, "Ed25519" | "X25519"> = { "2b6570": "Ed25519", "2b656e": "X25519" };
const unhex = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const oid = (s: string): Uint8Array<ArrayBuffer> => der(0x06, unhex(s));

/** An object identifier the way people write it, such as 1.3.101.112. */
export function dotted(id: string): string {
  const arcs: number[] = [];
  let arc = 0;
  for (const b of unhex(id)) {
    arc = arc * 128 + (b & 127);
    if (b < 128) { arcs.push(arc); arc = 0; }
  }
  const [first = 0, ...rest] = arcs;
  const top = Math.min(2, Math.floor(first / 40));
  const text = [top, first - top * 40, ...rest].join(".");
  return text.length > 60 ? `${text.slice(0, 60)}…` : text;
}

const spkiOf = (algorithm: Uint8Array, key: Uint8Array): Uint8Array<ArrayBuffer> =>
  der(0x30, algorithm, der(0x03, new Uint8Array([0]), key));
/** PKCS#1 RSAPublicKey -> SubjectPublicKeyInfo (rsaEncryption OID, NULL parameters). */
const pkcs1ToSpki = (pkcs1: Uint8Array): Uint8Array<ArrayBuffer> => spkiOf(der(0x30, oid(RSA_OID), new Uint8Array([5, 0])), pkcs1);

/** Certificate -> tbsCertificate -> subjectPublicKeyInfo (the 7th field, 6th without the version). */
function certToSpki(cert: Uint8Array): Uint8Array<ArrayBuffer> {
  const outer = tlv(cert, 0);
  const tbs = tlv(cert, outer.start);
  if (outer.tag !== 0x30 || tbs.tag !== 0x30) throw new Error("the key or certificate is malformed");
  let pos = tbs.start;
  if (cert[pos] === 0xa0) pos = tlv(cert, pos).end; // [0] version
  for (let i = 0; i < 5; i++) pos = tlv(cert, pos).end; // serial, signature, issuer, validity, subject
  const spki = tlv(cert, pos);
  if (spki.tag !== 0x30) throw new Error("the key or certificate is malformed");
  return cert.slice(pos, spki.end);
}

// ---------- PEM and JSON ----------
const PEM_KINDS = { "PUBLIC KEY": "spki", "RSA PUBLIC KEY": "pkcs1", CERTIFICATE: "certificate" } as const;
export type KeySource = (typeof PEM_KINDS)[keyof typeof PEM_KINDS] | "jwk";

/** Every public key and certificate block in the text, in order, as SPKI. */
function pemKeys(text: string): { source: KeySource; spki: () => Uint8Array<ArrayBuffer> }[] {
  return [...text.matchAll(/-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE)-----([\s\S]+?)-----END \1-----/g)].map((m) => {
    const source = PEM_KINDS[m[1] as keyof typeof PEM_KINDS];
    return {
      source,
      spki: () => {
        let bytes: Uint8Array<ArrayBuffer>;
        try { bytes = fromBase64(m[2]!.replace(/\s+/g, "")); } catch { throw new Error("the PEM key is not valid base64"); }
        return source === "spki" ? bytes : source === "pkcs1" ? pkcs1ToSpki(bytes) : certToSpki(bytes);
      },
    };
  });
}

/** The members that only a private JWK has (RFC 7518 sections 6.2.2 and 6.3.2). */
const isPrivate = (jwk: Jwk): boolean => ["d", "p", "q", "dp", "dq", "qi", "oth"].some((m) => m in jwk);

/** A JWK, or the keys of a JWKS. */
function readJwks(text: string): { set: boolean; keys: Jwk[] } {
  let parsed: Jwk & { keys?: unknown };
  try { parsed = JSON.parse(text); } catch { throw new Error("the JWK is not valid JSON"); }
  const set = Array.isArray(parsed.keys);
  const keys = (set ? parsed.keys : [parsed]) as Jwk[];
  if (keys.some((k) => typeof k !== "object" || k === null || Array.isArray(k))) throw new Error("the JWKS holds something that is not a key");
  // A set is published; a shared secret in one is either leaked or an invitation to mix up the two.
  const secrets = keys.filter((k) => k.kty === "oct").length;
  if (secrets && secrets < keys.length) throw new Error("the JWKS mixes shared secrets with public keys");
  return { set, keys };
}

// ---------- the key for one token ----------
const JWS_KTY: Record<string, string> = { HS: "oct", RS: "RSA", PS: "RSA", ES: "EC", Ed: "OKP" };

/** Reads the key a user pasted for a token with this header; anything that is not a key is a secret. */
export function parseKey(text: string, header: Record<string, unknown>): ParsedKey {
  const t = text.trim();
  if (!t) throw new Error("enter the secret or public key");
  if (/PRIVATE KEY-----/.test(t)) throw new Error("never paste a private key; use the public key");
  const pem = pemKeys(t)[0];
  if (pem) return { kind: "spki", der: pem.spki() };
  if (!t.startsWith("{")) return { kind: "secret", bytes: new TextEncoder().encode(t) };

  const { set, keys } = readJwks(t);
  let jwk = keys[0]!;
  if (set) {
    // a JWKS: pick the key named by the token's kid
    const kid = typeof header["kid"] === "string" ? header["kid"] : undefined;
    if (kid === undefined) {
      if (keys.length !== 1) throw new Error("the token has no kid, so paste a single key instead of a JWKS");
    } else {
      let found = keys.filter((k) => k.kid === kid);
      // RFC 7517 section 4.5 lets keys of different types share a kid; the token's alg tells them apart.
      if (found.length > 1) found = found.filter((k) => k.kty === JWS_KTY[String(header["alg"]).slice(0, 2)]);
      if (!found.length) throw new Error(`no key in the JWKS has kid ${kid}`);
      if (found.length > 1) throw new Error(`several keys in the JWKS have kid ${kid}`);
      jwk = found[0]!;
    }
  }
  if (isPrivate(jwk)) throw new Error("never paste a private key; use the public key");
  if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes("verify")) throw new Error("this key is not for signatures");
  if (jwk.use !== undefined && jwk.use !== "sig") throw new Error("this key is not for signatures");
  const sameAlg = (x: unknown, y: unknown): boolean => x === y || (["EdDSA", "Ed25519"].includes(String(x)) && ["EdDSA", "Ed25519"].includes(String(y)));
  if (jwk.alg !== undefined && !sameAlg(jwk.alg, header["alg"])) throw new Error(`the key is for ${jwk.alg}, not ${String(header["alg"])}`);
  return { kind: "jwk", jwk };
}

// ---------- numbers ----------
const big = (b: Uint8Array): bigint => (b.length ? BigInt(`0x${toHex(b)}`) : 0n);
const bitLength = (n: bigint): number => (n > 0n ? n.toString(2).length : 0);
/** Big-endian bytes; without a length, as few as the number needs. */
function bytesOf(n: bigint, length = Math.max(1, Math.ceil(bitLength(n) / 8))): Uint8Array<ArrayBuffer> {
  return unhex(n.toString(16).padStart(length * 2, "0"));
}
const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;
function powMod(base: bigint, exp: bigint, m: bigint): bigint {
  let r = 1n;
  for (let b = mod(base, m); exp > 0n; exp >>= 1n, b = (b * b) % m) if (exp & 1n) r = (r * b) % m;
  return r;
}
/** The largest r with r * r <= n (Newton's method, from above). */
function isqrt(n: bigint): bigint {
  if (n < 2n) return n;
  let r = 1n << BigInt(Math.ceil(bitLength(n) / 2));
  for (;;) {
    const next = (r + n / r) >> 1n;
    if (next >= r) return r;
    r = next;
  }
}

// ---------- RSA ----------
export const MIN_RSA_BITS = 2048; // RFC 7518 section 3.3
const MAX_RSA_BITS = 16_384; // the largest that browsers import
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

const SIEVE = 65_536;
let primes: bigint[] | undefined;
function smallPrimes(): bigint[] {
  if (primes) return primes;
  const composite = new Uint8Array(SIEVE);
  primes = [];
  for (let i = 2; i < SIEVE; i++) {
    if (composite[i]) continue;
    primes.push(BigInt(i));
    for (let j = i * i; j < SIEVE; j += i) composite[j] = 1;
  }
  return primes;
}

const FERMAT_STEPS = 1000;
/**
 * Fermat's method: n = a² - b² with a just above √n when both primes are close together. A sound
 * key has primes so far apart that no number of steps helps; a fixed count keeps the time bounded.
 */
function hasClosePrimes(n: bigint): boolean {
  let a = isqrt(n) + 1n;
  let b2 = a * a - n;
  for (let i = 0; i < FERMAT_STEPS; i++) {
    // squares end in 0, 1, 4 or 9 in base 16: skips three quarters of the square roots
    if ([0n, 1n, 4n, 9n].includes(b2 & 15n)) {
      const b = isqrt(b2);
      if (b * b === b2) return true;
    }
    b2 += 2n * a + 1n;
    a += 1n;
  }
  return false;
}

export type RsaFlaw =
  | { code: "small-rsa"; bits: number }
  | { code: "roca" }
  | { code: "small-factor"; factor: number }
  | { code: "square" }
  | { code: "close-primes" };

/** Known ways for an RSA modulus to be weak. Everything but `small-rsa` gives the private key away. */
export function rsaFlaws(modulus: Uint8Array): RsaFlaw[] {
  const n = big(modulus);
  const bits = bitLength(n);
  if (bits > MAX_RSA_BITS) throw new Error("RSA keys over 16384 bits are not supported");
  const out: RsaFlaw[] = [];
  if (bits < MIN_RSA_BITS) out.push({ code: "small-rsa", bits });
  if (isRoca(modulus)) out.push({ code: "roca" });
  const factor = smallPrimes().find((p) => n % p === 0n);
  if (n < 2n || factor) out.push({ code: "small-factor", factor: Number(factor ?? n) });
  else if (isqrt(n) ** 2n === n) out.push({ code: "square" });
  else if (hasClosePrimes(n)) out.push({ code: "close-primes" });
  return out;
}

/** With an exponent of 1 anyone can write a "signature"; an even one is not a key at all. */
export const isUsableExponent = (e: Uint8Array): boolean => (e.at(-1) ?? 0) % 2 === 1 && big(e) > 1n;

// ---------- elliptic curves ----------
interface Curve { oid: string; size: number; p: bigint; a: bigint; b: bigint }
const P256 = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const P384 = 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n;
const P521 = 2n ** 521n - 1n;
/** y² = x³ + ax + b over p, from FIPS 186-4 appendix D.1.2 and SEC 2 section 2.4.1. */
const CURVES: Record<string, Curve> = {
  "P-256": { oid: "2a8648ce3d030107", size: 32, p: P256, a: -3n, b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn },
  "P-384": { oid: "2b81040022", size: 48, p: P384, a: -3n, b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn },
  "P-521": { oid: "2b81040023", size: 66, p: P521, a: -3n, b: 0x51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n },
  secp256k1: { oid: "2b8104000a", size: 32, p: 2n ** 256n - 2n ** 32n - 977n, a: 0n, b: 7n },
};
const rhs = (c: Curve, x: bigint): bigint => mod(x * x * x + c.a * x + c.b, c.p);
const onCurve = (c: Curve, x: bigint, y: bigint): boolean => x < c.p && y < c.p && (y * y) % c.p === rhs(c, x);

const P25519 = 2n ** 255n - 19n;
const D25519 = mod(-121_665n * powMod(121_666n, P25519 - 2n, P25519), P25519);
const little = (b: Uint8Array): bigint => big(b.slice().reverse());

/**
 * Whether the point of Curve25519 with this x-coordinate (X / Z) vanishes when multiplied by 8. Only
 * a handful do, and with one of them a shared secret or a signature no longer depends on a private key.
 */
function hasSmallOrder(X: bigint, Z: bigint): boolean {
  const p = P25519;
  for (let i = 0; i < 3; i++) {
    const xx = X * X, zz = Z * Z, xz = X * Z;
    [X, Z] = [mod((xx - zz) ** 2n, p), mod(4n * xz * (xx + 486_662n * xz + zz), p)];
  }
  return Z === 0n;
}

/** What is wrong with the 32 bytes of an Ed25519 or X25519 public key, if anything. */
export function okpFlaw(crv: "Ed25519" | "X25519", key: Uint8Array): "off-curve" | "small-order" | null {
  const v = little(key) & ((1n << 255n) - 1n);
  if (crv === "X25519") return hasSmallOrder(v % P25519, 1n) ? "small-order" : null; // every u is a valid input (RFC 7748)
  if (v >= P25519) return "off-curve"; // RFC 8032 section 5.1.3
  // x² = (y² - 1) / (dy² + 1) must be a square; u = (1 + y) / (1 - y) is the same point on Curve25519
  const u = mod(v * v - 1n, P25519), w = mod(D25519 * v * v + 1n, P25519);
  if (powMod(u * w, (P25519 - 1n) / 2n, P25519) === P25519 - 1n) return "off-curve";
  return hasSmallOrder(1n + v, mod(1n - v, P25519)) ? "small-order" : null;
}

// ---------- the key check ----------
type PublicKey =
  | { type: "RSA"; n: Uint8Array; e: Uint8Array }
  | { type: "EC"; crv: string; x: bigint; y: bigint }
  | { type: "OKP"; crv: "Ed25519" | "X25519"; x: Uint8Array };

export type KeyProblem = { bad: boolean } & (
  | RsaFlaw
  | { code: "broken-exponent" | "off-curve" | "small-order" | "encoding" | "mixed-use" | "duplicate-kid" }
  | { code: "odd-exponent"; e: string }
  | { code: "wrong-alg" | "unknown-alg"; alg: string }
);

export interface KeyReport {
  source: KeySource;
  /** RSA, or the name of the curve. */
  name: string;
  bits: number;
  kid?: string;
  /** RFC 7638, base64url of SHA-256. */
  thumbprint: string;
  /** SHA-256 of the DER SubjectPublicKeyInfo, in hex. */
  spkiSha256: string;
  problems: KeyProblem[];
}
/** One entry per pasted key; an unreadable key does not hide the others. */
export type KeyResult = KeyReport | { source: KeySource; kid?: string; error: string };
export const MAX_KEYS = 50;

export function parseSpki(buf: Uint8Array): { key: PublicKey; pssOnly: boolean } {
  const [alg, bits] = pair(buf, 0, buf.length, 0x30, 0x03);
  const algStart = tlv(buf, 0).start;
  const [id, params, ...more] = elements(buf, algStart, alg.end);
  if (id?.tag !== 0x06 || more.length || buf[bits.start] !== 0) throw new Error("the key or certificate is malformed"); // 0: no unused bits
  const name = toHex(buf.slice(id.start, id.end));
  const start = bits.start + 1;
  const body = buf.slice(start, bits.end);
  if (name === RSA_OID || name === RSA_PSS_OID) {
    const [n, e] = pair(buf, start, bits.end, 0x02, 0x02).map((i) => {
      // the sign bit must be clear, and a leading zero byte is only allowed to keep it clear
      const int = buf.slice(i.start, i.end);
      if (!int.length || int[0]! >= 128 || (int.length > 1 && int[0] === 0 && int[1]! < 128)) throw new Error("the key or certificate is malformed");
      return int.length > 1 && int[0] === 0 ? int.slice(1) : int;
    });
    return { key: { type: "RSA", n: n!, e: e! }, pssOnly: name === RSA_PSS_OID };
  }
  if (name === EC_OID) {
    // Parameters written out in full can describe a curve whose private keys the author knows.
    if (params?.tag !== 0x06) throw new Error("the key describes its own curve instead of naming a standard one");
    const curveOid = toHex(buf.slice(params.start, params.end));
    const [crv, c] = Object.entries(CURVES).find(([, v]) => v.oid === curveOid) ?? [];
    if (!crv || !c) throw new Error(`keys of type ${dotted(curveOid)} are not supported`);
    const x = big(body.slice(1, 1 + c.size));
    if (body[0] === 4 && body.length === 1 + 2 * c.size) return { key: { type: "EC", crv, x, y: big(body.slice(1 + c.size)) }, pssOnly: false };
    if ((body[0] === 2 || body[0] === 3) && body.length === 1 + c.size) {
      // compressed: p is 3 mod 4 on all of these curves. Without a root the point fails `onCurve`.
      const y = powMod(rhs(c, x), (c.p + 1n) / 4n, c.p);
      return { key: { type: "EC", crv, x, y: (y & 1n) === BigInt(body[0] & 1) ? y : mod(-y, c.p) }, pssOnly: false };
    }
    throw new Error("the key or certificate is malformed");
  }
  const crv = OKP_OIDS[name];
  if (!crv) throw new Error(`keys of type ${dotted(name)} are not supported`);
  if (params || body.length !== 32) throw new Error("the key or certificate is malformed"); // RFC 8410 section 3
  return { key: { type: "OKP", crv, x: body }, pssOnly: false };
}

function buildSpki(key: PublicKey): Uint8Array<ArrayBuffer> {
  if (key.type === "RSA") {
    const int = (b: Uint8Array): Uint8Array => der(0x02, b[0]! >= 128 ? new Uint8Array([0, ...b]) : b);
    return pkcs1ToSpki(der(0x30, int(key.n), int(key.e)));
  }
  if (key.type === "EC") {
    const c = CURVES[key.crv]!;
    return spkiOf(der(0x30, oid(EC_OID), oid(c.oid)), new Uint8Array([4, ...bytesOf(key.x, c.size), ...bytesOf(key.y, c.size)]));
  }
  return spkiOf(der(0x30, oid(Object.keys(OKP_OIDS).find((o) => OKP_OIDS[o] === key.crv)!)), key.x);
}

function parseJwk(jwk: Jwk): { key: PublicKey; canonical: boolean } {
  let canonical = true;
  /** A number: at `size` bytes where the size is fixed, without leading zeros otherwise. */
  const field = (name: "n" | "e" | "x" | "y", size?: number): Uint8Array<ArrayBuffer> => {
    const bytes = typeof jwk[name] === "string" ? strictBase64Url(jwk[name]) : null;
    if (!bytes?.length) throw new Error(`the JWK has no valid ${name}`);
    const short = bytesOf(big(bytes));
    if (size && short.length > size) throw new Error(`the JWK has no valid ${name}`);
    const right = size ? bytesOf(big(bytes), size) : short;
    if (right.length !== bytes.length) canonical = false;
    return right;
  };
  if (jwk.kty === "RSA") return { key: { type: "RSA", n: field("n"), e: field("e") }, canonical };
  const crv = String(jwk.crv);
  const c = Object.hasOwn(CURVES, crv) ? CURVES[crv] : undefined;
  if (jwk.kty === "EC" && c) return { key: { type: "EC", crv, x: big(field("x", c.size)), y: big(field("y", c.size)) }, canonical };
  if (jwk.kty === "OKP" && (crv === "Ed25519" || crv === "X25519")) {
    const x = strictBase64Url(String(jwk.x));
    if (x?.length !== 32) throw new Error("the JWK has no valid x");
    return { key: { type: "OKP", crv, x }, canonical };
  }
  throw new Error(`keys of type ${[jwk.kty, jwk.crv].filter((s) => s !== undefined).join(" ") || "?"} are not supported`);
}

/** The members and order of RFC 7638 section 3.2, and RFC 8037 section 2 for OKP. */
function thumbprintInput(key: PublicKey): string {
  if (key.type === "RSA") return JSON.stringify({ e: toBase64Url(key.e), kty: "RSA", n: toBase64Url(key.n) });
  if (key.type === "OKP") return JSON.stringify({ crv: key.crv, kty: "OKP", x: toBase64Url(key.x) });
  const at = (v: bigint): string => toBase64Url(bytesOf(v, CURVES[key.crv]!.size));
  return JSON.stringify({ crv: key.crv, kty: "EC", x: at(key.x), y: at(key.y) });
}

type Purpose = "sig" | "enc";
/** What a JOSE algorithm is for and which keys it takes; null for one this list does not know. */
function algFit(alg: string, name: string): { fits: boolean; purpose?: Purpose } | null {
  const sig: Record<string, string> = { ES256: "P-256", ES384: "P-384", ES512: "P-521", ES256K: "secp256k1", EdDSA: "Ed25519", Ed25519: "Ed25519" };
  if (/^[RP]S(256|384|512)$/.test(alg)) return { fits: name === "RSA", purpose: "sig" };
  if (Object.hasOwn(sig, alg)) return { fits: name === sig[alg], purpose: "sig" };
  if (/^RSA(1_5|-OAEP(-(256|384|512))?)$/.test(alg)) return { fits: name === "RSA", purpose: "enc" };
  if (/^ECDH-ES(\+A(128|192|256)KW)?$/.test(alg)) return { fits: /^(P-|X25519)/.test(name), purpose: "enc" };
  // algorithms with a shared secret, or none at all: never right for a public key
  if (/^(HS\d+|none|dir|A\d+(GCM)?(KW)?|PBES2-.*)$/i.test(alg)) return { fits: false };
  return null;
}

const OP_PURPOSE: Record<string, Purpose> = {
  sign: "sig", verify: "sig", encrypt: "enc", decrypt: "enc", wrapKey: "enc", unwrapKey: "enc", deriveKey: "enc", deriveBits: "enc",
};

function keyProblems(key: PublicKey, name: string, jwk: Jwk | null, pssOnly: boolean): KeyProblem[] {
  const out: KeyProblem[] = [];
  if (key.type === "RSA") {
    const e = big(key.e);
    if (!isUsableExponent(key.e)) out.push({ bad: true, code: "broken-exponent" });
    else if (e !== 65_537n) out.push({ bad: false, code: "odd-exponent", e: e < 2n ** 64n ? String(e) : `≈ 2^${bitLength(e) - 1}` });
    out.push(...rsaFlaws(key.n).map((f) => ({ bad: true, ...f })));
  } else if (key.type === "EC") {
    if (!onCurve(CURVES[key.crv]!, key.x, key.y)) out.push({ bad: true, code: "off-curve" });
  } else {
    const flaw = okpFlaw(key.crv, key.x);
    if (flaw) out.push({ bad: true, code: flaw });
  }
  const purposes = new Set<Purpose>();
  if (name === "Ed25519" || pssOnly) purposes.add("sig");
  if (name === "X25519") purposes.add("enc");
  if (typeof jwk?.alg === "string") {
    const fit = algFit(jwk.alg, name);
    if (!fit) out.push({ bad: false, code: "unknown-alg", alg: jwk.alg });
    else if (!fit.fits) out.push({ bad: true, code: "wrong-alg", alg: jwk.alg });
    else if (fit.purpose) purposes.add(fit.purpose);
  }
  if (jwk?.use === "sig" || jwk?.use === "enc") purposes.add(jwk.use);
  if (Array.isArray(jwk?.key_ops)) for (const op of jwk.key_ops) if (Object.hasOwn(OP_PURPOSE, op)) purposes.add(OP_PURPOSE[op]!);
  if (purposes.size > 1) out.push({ bad: true, code: "mixed-use" });
  return out;
}

const sha256 = async (data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest("SHA-256", data));

export async function report(source: KeySource, key: PublicKey, spki: Uint8Array<ArrayBuffer>, jwk: Jwk | null, pssOnly: boolean): Promise<KeyReport> {
  const name = key.type === "RSA" ? "RSA" : key.crv;
  return {
    source, name,
    bits: key.type === "RSA" ? bitLength(big(key.n)) : key.type === "EC" ? bitLength(CURVES[key.crv]!.p) : 255,
    thumbprint: toBase64Url(await sha256(new TextEncoder().encode(thumbprintInput(key)))),
    spkiSha256: toHex(await sha256(spki)),
    problems: keyProblems(key, name, jwk, pssOnly),
  };
}

/**
 * Examines every public key in the text. Throws when there is none, or when there is something in it
 * that must not be shared; a single key that cannot be read becomes an entry with an `error`.
 */
export async function inspectKeys(text: string): Promise<{ keys: KeyResult[]; skipped: number }> {
  const t = text.trim();
  if (!t) throw new Error("enter a public key");
  if (/PRIVATE KEY-----|^PuTTY-User-Key-File/m.test(t)) throw new Error("never paste a private key; use the public key");

  const jobs: { source: KeySource; jwk: Jwk | null; run: () => Promise<KeyReport> }[] = [];
  if (t.startsWith("{")) {
    const { keys } = readJwks(t);
    if (keys.some(isPrivate)) throw new Error("never paste a private key; use the public key");
    if (keys.some((k) => k.kty === "oct")) throw new Error("this is a shared secret, not a public key");
    if (!keys.length) throw new Error("the JWKS is empty");
    for (const jwk of keys) {
      jobs.push({ source: "jwk", jwk, run: async () => {
        const { key, canonical } = parseJwk(jwk);
        const r = await report("jwk", key, buildSpki(key), jwk, false);
        if (!canonical) r.problems.push({ bad: false, code: "encoding" });
        if (jwk.kid !== undefined && keys.some((k) => k !== jwk && k.kid === jwk.kid && k.kty === jwk.kty)) r.problems.push({ bad: true, code: "duplicate-kid" });
        return r;
      } });
    }
  } else {
    for (const { source, spki } of pemKeys(t)) {
      jobs.push({ source, jwk: null, run: async () => {
        const bytes = spki();
        const { key, pssOnly } = parseSpki(bytes);
        return report(source, key, bytes, null, pssOnly);
      } });
    }
    if (!jobs.length) throw new Error("this is not a public key: paste a PEM block, a certificate, a JWK or a JWKS");
  }

  const out: KeyResult[] = [];
  for (const { source, jwk, run } of jobs.slice(0, MAX_KEYS)) {
    if (out.length) await new Promise((ok) => setTimeout(ok, 0)); // a large set must not freeze the page
    const kid = typeof jwk?.kid === "string" ? { kid: jwk.kid } : {};
    try { out.push({ ...(await run()), ...kid }); }
    catch (e) { out.push({ source, ...kid, error: (e as Error).message }); }
  }
  return { keys: out, skipped: jobs.length - out.length };
}
