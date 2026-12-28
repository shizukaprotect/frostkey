// Self-test: runs in the user's own browser and checks that every primitive FrostKey relies on gives
// the published answer, and that FrostKey's own formats refuse whatever was changed.
//
// Known answers come only from published standards, named next to each check. The tamper checks make
// a fresh ciphertext, open it once unchanged, and then expect every damaged copy to be refused for
// one of the reasons the app gives; an unexpected error counts as a failure, not as a refusal.
//
// It catches a broken or unusual browser and a bad build. It cannot catch a dishonest copy of
// FrostKey, which could just as well show green ticks: for that, see SHA256SUMS.

import { argon2id } from "@noble/hashes/argon2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { concat, fromBase64, toBase64, toBase64Url, toHex } from "./bytes.ts";
import { decryptText, digest, encryptText, verifyJws, HASHES } from "./core.ts";
import { deriveArgon2, deriveScrypt, type Kdf } from "./kdf.ts";
import { bytesSource, encryptStream, openEncrypted } from "./files.ts";
import { constantTimeEqual, encryptAge, openAge } from "./age.ts";
import { times } from "./shares.ts";
import { ageKeyPair, x25519 } from "./age-keys.ts";

type Bytes = Uint8Array<ArrayBuffer>;
const utf8 = (s: string): Bytes => new TextEncoder().encode(s);
const hex = (s: string): Bytes => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));

export type Group = "primitives" | "text" | "file" | "age";
export type FormatCheck = "open" | "password" | "flip" | "cut" | "chunks";
export interface SelfCheck {
  group: Group;
  /** An algorithm name, the same in every language; format checks have a `check` instead. */
  name?: string;
  /** Where the known answer was published. */
  source?: string;
  check?: FormatCheck;
  run(): Promise<void>;
}
export interface Outcome {
  state: "pass" | "fail" | "unsupported";
  /** Only for failures: what went wrong, and with which part. */
  reason?: "wrong" | "accepted" | "error";
  detail?: string;
}

class Failure extends Error {
  readonly reason: "wrong" | "accepted";
  constructor(reason: "wrong" | "accepted", what: string) { super(what); this.reason = reason; }
}
function same(what: string, got: Uint8Array, want: string): void {
  if (toHex(got) !== want) throw new Failure("wrong", what);
}
/** The reasons FrostKey gives for refusing data. Anything else means that the check itself broke. */
const REFUSAL = /wrong password|tampered|truncated|corrupted|malformed|base64|end of the payload|^not an? |encrypted to a key|unsupported key-derivation/;
async function refused(what: string, open: () => unknown, expected = REFUSAL): Promise<void> {
  await breathe();
  try { await open(); } catch (e) {
    // opened, only with the wrong content: that is not a refusal
    if (!(e instanceof Failure) && expected.test((e as Error).message)) return;
    if (!(e instanceof Failure)) throw e;
  }
  throw new Failure("accepted", what);
}
let lastBreath = 0;
/** Lets the page paint and answer clicks, at most every 30 ms; the work in between runs on its thread. */
async function breathe(): Promise<void> {
  if (performance.now() - lastBreath < 30) return;
  await new Promise((ok) => setTimeout(ok, 0));
  lastBreath = performance.now();
}
const flip = (data: Uint8Array, at: number, mask = 1): Bytes => {
  const out = new Uint8Array(data);
  out[at]! ^= mask;
  return out;
};

// ---------- primitives ----------

/** Every single-byte change and every shortened copy of an AEAD's input must be refused. */
async function aeadTamper(iv: Bytes, aad: Bytes, ct: Bytes, open: (iv: Bytes, aad: Bytes, ct: Bytes) => unknown): Promise<void> {
  // Browsers and libraries word this error differently, so any will do; `open` was just seen to work.
  const no = (what: string, fn: () => unknown): Promise<void> => refused(what, fn, /^/);
  await open(iv, aad, ct);
  for (let i = 0; i < iv.length; i++) await no(`nonce[${i}]`, () => open(flip(iv, i), aad, ct));
  for (let i = 0; i < aad.length; i++) await no(`aad[${i}]`, () => open(iv, flip(aad, i), ct));
  for (let i = 0; i < ct.length; i++) {
    await no(`ciphertext[${i}]`, () => open(iv, aad, flip(ct, i, 1 << (i % 8))));
    await no(`ciphertext[0..${i}]`, () => open(iv, aad, ct.slice(0, i)));
  }
}

async function aesGcm(): Promise<void> {
  const key = await crypto.subtle.importKey("raw", hex("feffe9928665731c6d6a8f9467308308".repeat(2)), "AES-GCM", false, ["encrypt", "decrypt"]);
  const iv = hex("cafebabefacedbaddecaf888"), aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
  const plain = hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plain));
  same("ciphertext", ct, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
    + "76fc6ece0f4e1768cddf8853bb2d551b");
  const open = async (n: Bytes, a: Bytes, c: Bytes): Promise<void> => {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: n, additionalData: a }, key, c);
    if (toHex(pt) !== toHex(plain)) throw new Failure("wrong", "plaintext");
  };
  await aeadTamper(iv, aad, ct, open);
}

async function chacha(): Promise<void> {
  const key = Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i);
  const nonce = hex("070000004041424344454647"), aad = hex("50515253c0c1c2c3c4c5c6c7");
  const plain = utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const ct = new Uint8Array(chacha20poly1305(key, nonce, aad).encrypt(plain));
  same("ciphertext", ct, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b29"
    + "05d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691");
  await aeadTamper(nonce, aad, ct, (n, a, c) => {
    if (toHex(chacha20poly1305(key, n, a).decrypt(c)) !== toHex(plain)) throw new Failure("wrong", "plaintext");
  });
}

async function hmacs(): Promise<void> {
  const key = utf8("Jefe"), data = utf8("what do ya want for nothing?");
  const want: Record<string, string> = {
    "SHA-256": "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    "SHA-384": "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
    "SHA-512": "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
  };
  for (const [hash, mac] of Object.entries(want)) {
    const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash }, false, ["sign", "verify"]);
    same(hash, new Uint8Array(await crypto.subtle.sign("HMAC", k, data)), mac);
    for (let i = 0; i < mac.length / 2; i++) {
      if (await crypto.subtle.verify("HMAC", k, flip(hex(mac), i), data)) throw new Failure("accepted", `${hash}[${i}]`);
    }
  }
  same("SHA-256 (age)", hmac(sha256, key, data), want["SHA-256"]!); // the library that age files use
}

async function argon2(): Promise<void> {
  const fill = (n: number, v: number): Uint8Array => new Uint8Array(n).fill(v);
  same("Argon2id", argon2id(fill(32, 1), fill(16, 2), { t: 3, m: 32, p: 4, dkLen: 32, key: fill(8, 3), personalization: fill(12, 4) }),
    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
  // The app derives keys in a worker, which must agree with the code that was just checked.
  const pw = utf8("FrostKey"), salt = fill(16, 7), cost = { m: 64, t: 3, p: 1 };
  same("worker", await deriveArgon2(pw.slice(), salt, cost), toHex(argon2id(pw, salt, { ...cost, dkLen: 32 })));
}

/** A signed token must verify; with its signature or its payload changed, or cut short, it must not. */
async function signature(token: string, jwk: object): Promise<void> {
  const key = JSON.stringify(jwk);
  if (!(await verifyJws(token, key)).valid) throw new Failure("wrong", "signature");
  const [head, payload, sig] = token.split(".") as [string, string, string];
  const raw = fromBase64(sig.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(-sig.length & 3));
  const bad = async (what: string, t: string): Promise<void> => {
    await breathe();
    if ((await verifyJws(t, key)).valid) throw new Failure("accepted", what);
  };
  for (let i = 0; i < raw.length; i += 7) await bad(`signature[${i}]`, `${head}.${payload}.${toBase64Url(flip(raw, i))}`);
  await bad("signature[last]", `${head}.${payload}.${toBase64Url(flip(raw, raw.length - 1))}`);
  await bad("short signature", `${head}.${payload}.${toBase64Url(raw.slice(0, -1))}`);
  await bad("empty signature", `${head}.${payload}.`);
  await bad("payload", `${head}.${payload.slice(0, -4)}AAAA.${sig}`);
}

/** Example tokens from RFC 7515 appendix A and RFC 8037 appendix A, with the public keys given there. */
const CLAIMS = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
const RS256 = {
  sig: "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4"
    + "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv"
    + "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw",
  n: "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOW"
    + "vG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9k"
    + "G4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
};
const ES512 = {
  sig: "AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7Xdt"
    + "AG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn",
  x: "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk",
  y: "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2",
};

/** RFC 6979 appendix A.2.6: ECDSA over P-384, message "sample", SHA-384. */
async function p384(): Promise<void> {
  const point = hex("04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
    + "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720");
  const sig = hex("94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46"
    + "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8");
  const key = await crypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-384" }, false, ["verify"]);
  const ok = (s: Bytes, message = "sample"): Promise<boolean> => crypto.subtle.verify({ name: "ECDSA", hash: "SHA-384" }, key, s, utf8(message));
  if (!(await ok(sig))) throw new Failure("wrong", "signature");
  for (let i = 0; i < sig.length; i += 7) if (await ok(flip(sig, i))) throw new Failure("accepted", `signature[${i}]`);
  if (await ok(sig, "samplf")) throw new Failure("accepted", "message");
}

/** RSA-PSS signatures are random, so this one is made here and checked through the JWT code. */
async function pss(): Promise<void> {
  const params = { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
  const { publicKey, privateKey } = await crypto.subtle.generateKey(params, false, ["sign", "verify"]);
  const head = `${toBase64Url(utf8('{"alg":"PS256"}'))}.${CLAIMS}`;
  const sig = await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, privateKey, utf8(head));
  const { kty, n, e } = await crypto.subtle.exportKey("jwk", publicKey);
  await signature(`${head}.${toBase64Url(sig)}`, { kty, n, e });
}

const OKP_KEY = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };
async function ed25519(): Promise<void> {
  // Some browsers still lack Ed25519; this import tells that apart from a wrong answer.
  await crypto.subtle.importKey("jwk", OKP_KEY, "Ed25519", false, ["verify"]);
  await signature("eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc."
    + "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg", OKP_KEY);
}

const primitives: Omit<SelfCheck, "group">[] = [
  ...HASHES.map((h) => ({
    name: h, source: "FIPS 180-4, \"abc\"",
    run: async () => same("digest", hex(await digest(h, "abc")), {
      "SHA-1": "a9993e364706816aba3e25717850c26c9cd0d89d",
      "SHA-256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      "SHA-384": "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
      "SHA-512": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    }[h]),
  })),
  { name: "AES-256-GCM", source: "McGrew & Viega, GCM specification (NIST), test case 16", run: aesGcm },
  { name: "ChaCha20-Poly1305", source: "RFC 8439 §2.8.2", run: chacha },
  { name: "Argon2id", source: "RFC 9106 §5.3", run: argon2 },
  { name: "scrypt", source: "RFC 7914 §12", run: async () => same("key", await deriveScrypt("pleaseletmein", utf8("SodiumChloride"), 14),
    "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2") }, // the first 32 of 64 bytes
  { name: "PBKDF2-HMAC-SHA-256", source: "RFC 7914 §11", run: async () => {
    const key = await crypto.subtle.importKey("raw", utf8("passwd"), "PBKDF2", false, ["deriveBits"]);
    const out = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: utf8("salt"), iterations: 1 }, key, 512);
    same("key", new Uint8Array(out), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
  } },
  { name: "HKDF-SHA-256", source: "RFC 5869 A.1", run: async () => same("key",
    hkdf(sha256, new Uint8Array(22).fill(11), hex("000102030405060708090a0b0c"), hex("f0f1f2f3f4f5f6f7f8f9"), 42),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865") },
  { name: "HMAC-SHA-256/384/512", source: "RFC 4231 §4.3", run: hmacs },
  { name: "RS256", source: "RFC 7515 A.2", run: () => signature(`eyJhbGciOiJSUzI1NiJ9.${CLAIMS}.${RS256.sig}`, { kty: "RSA", n: RS256.n, e: "AQAB" }) },
  { name: "PS256", run: pss },
  { name: "ES256", source: "RFC 7515 A.3", run: () => signature(
    `eyJhbGciOiJFUzI1NiJ9.${CLAIMS}.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q`,
    { kty: "EC", crv: "P-256", x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" }) },
  { name: "ES384", source: "RFC 6979 A.2.6", run: p384 },
  { name: "ES512", source: "RFC 7515 A.4", run: () => signature(`eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA.${ES512.sig}`, { kty: "EC", crv: "P-521", x: ES512.x, y: ES512.y }) },
  { name: "EdDSA (Ed25519)", source: "RFC 8037 A.4", run: ed25519 },
  { name: "GF(2⁸)", source: "FIPS 197 §4.2", run: async () => same("product", Uint8Array.of(times(0x57, 0x83), times(0x57, 0x13)), "c1fe") },
  { name: "X25519", source: "RFC 7748 §6.1", run: async () => {
    const alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const bob = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    same("shared secret", await x25519(alice, bob), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    await refused("a point of tiny order", () => x25519(alice, new Uint8Array(32)), /^the age key is broken/);
  } },
  // the public key that the age specification gives for its example, as a hash: it has 1,959 characters
  { name: "ML-KEM-768 + X25519", source: "age-encryption.org/v1", run: async () => {
    const { recipient } = await ageKeyPair(hex("31bda90fbf9fccdde5cfc0ed5a0378c5ea67ea193d7938b03b8c5dabb9a67de3"), true);
    same("public key", sha256(utf8(recipient)), "a091dd7e0ee9d62b75173dcc98441a0424baa941e66a8776e570a4ae60ff61ea");
  } },
];

// ---------- FrostKey's formats ----------
// Light settings, still within what decryption accepts, so that dozens of attempts take seconds.
const KDF: Kdf = { id: "argon2id", m: 8192, t: 1, p: 1 };
const PASSWORD = "correct horse ❄";

interface Format {
  seal(data: Bytes): Promise<Bytes>;
  /** Reads to the very end, as the app does before it reports success. */
  open(blob: Bytes, password?: string): Promise<Bytes>;
  sample: Bytes;
  /** One byte in every field. */
  fields(blob: Bytes): Record<string, number>;
  /** Where the chunks start and how long a full one is; absent for text. */
  chunks?(blob: Bytes): { start: number; size: number };
}

async function collect(stream: AsyncIterable<Uint8Array>): Promise<Bytes> {
  const parts: Uint8Array[] = [];
  for await (const p of stream) parts.push(p);
  return concat(...parts);
}
const pattern = (n: number): Bytes => Uint8Array.from({ length: n }, (_, i) => (i * 31 + (i >> 8)) & 255);

const text: Format = {
  sample: utf8("Gizli mesaj ❄"),
  seal: async (data) => fromBase64((await encryptText(new TextDecoder().decode(data), PASSWORD, KDF)).slice(4)),
  open: async (blob, password = PASSWORD) => utf8(await decryptText(`FK2.${toBase64(blob)}`, password)),
  fields: (b) => ({ "kdf id": 0, memory: 4, passes: 6, lanes: 8, salt: 9, iv: 25, ciphertext: 37, tag: b.length - 1 }),
};
const file: Format = {
  sample: pattern(3 * 4096 + 100),
  seal: (data) => collect(encryptStream(bytesSource(data), "rapor ❄.pdf", PASSWORD, { kdf: KDF, chunkSize: 4096 })),
  open: async (blob, password = PASSWORD) => {
    const f = await openEncrypted(bytesSource(blob), password);
    if (f.name !== "rapor ❄.pdf") throw new Failure("wrong", "name");
    return collect(f.chunks());
  },
  fields: (b) => ({
    magic: 0, "kdf id": 4, memory: 8, passes: 10, lanes: 12, salt: 13, "nonce prefix": 29, "chunk size": 39, reserved: 47,
    metadata: 48, "metadata tag": 319, "first chunk": 320, "last chunk": b.length - 17, tag: b.length - 1,
  }),
  chunks: () => ({ start: 320, size: 4096 + 16 }),
};
const ageHeader = (b: Uint8Array): string => {
  const s = new TextDecoder("latin1").decode(b.subarray(0, 1024));
  return s.slice(0, s.indexOf("\n", s.indexOf("\n--- ") + 1) + 1);
};
const age: Format = {
  sample: pattern(3 * 65_536 + 100),
  seal: (data) => collect(encryptAge(bytesSource(data), PASSWORD, { logN: 10 })),
  open: async (blob, password = PASSWORD) => collect((await openAge(bytesSource(blob), password)).chunks()),
  fields: (b) => {
    const h = ageHeader(b), stanza = h.indexOf("-> scrypt "), body = h.indexOf("\n", stanza) + 1;
    return {
      version: 20, stanza: stanza + 3, salt: stanza + 10, "work factor": body - 2, "file key": body, mac: h.indexOf("--- ") + 4,
      nonce: h.length, "first chunk": h.length + 16, "last chunk": b.length - 17, tag: b.length - 1,
    };
  },
  chunks: (b) => ({ start: ageHeader(b).length + 16, size: 65_536 + 16 }),
};

function formatChecks(group: Group, f: Format): SelfCheck[] {
  const sealed = async (): Promise<Bytes> => {
    const blob = await f.seal(f.sample);
    if (!constantTimeEqual(await f.open(blob), f.sample)) throw new Failure("wrong", "plaintext");
    return blob;
  };
  const checks: Partial<Record<FormatCheck, () => Promise<void>>> = {
    open: async () => { await sealed(); },
    password: async () => {
      const blob = await sealed();
      for (const pw of ["wrong", PASSWORD.slice(0, -1), `${PASSWORD} `]) await refused(JSON.stringify(pw), () => f.open(blob, pw));
    },
    flip: async () => {
      const blob = await sealed();
      for (const [name, at] of Object.entries(f.fields(blob))) await refused(name, () => f.open(flip(blob, at)));
    },
    cut: async () => {
      const blob = await sealed();
      const { start, size } = f.chunks?.(blob) ?? { start: blob.length, size: 1 };
      // inside every field, at every chunk boundary, and one byte short
      const cuts = new Set([...Object.values(f.fields(blob)), start, start + size, start + 2 * size, start + 3 * size]);
      for (const n of cuts) if (n < blob.length) await refused(`0..${n}`, () => f.open(blob.slice(0, n)));
      await refused("+1", () => f.open(concat(blob, new Uint8Array(1))));
    },
  };
  if (f.chunks) {
    checks.chunks = async () => {
      const blob = await sealed(), other = await f.seal(f.sample);
      const { start, size } = f.chunks!(blob);
      const head = blob.subarray(0, start), at = (i: number): Bytes => blob.slice(start + i * size, start + (i + 1) * size);
      const otherStart = f.chunks!(other).start;
      await refused("reordered", () => f.open(concat(head, at(1), at(0), at(2), at(3))));
      await refused("removed", () => f.open(concat(head, at(0), at(2), at(3))));
      await refused("repeated", () => f.open(concat(head, at(0), at(0), at(1), at(2), at(3))));
      await refused("from another file", () => f.open(concat(head, other.subarray(otherStart, otherStart + size), at(1), at(2), at(3))));
    };
  }
  return Object.entries(checks).map(([check, run]) => ({ group, check: check as FormatCheck, run }));
}

export const SELF_CHECKS: readonly SelfCheck[] = [
  ...primitives.map((p) => ({ group: "primitives" as const, ...p })),
  ...formatChecks("text", text), ...formatChecks("file", file), ...formatChecks("age", age),
];

export async function runCheck(check: SelfCheck): Promise<Outcome> {
  try {
    await check.run();
    return { state: "pass" };
  } catch (e) {
    if (e instanceof Failure) return { state: "fail", reason: e.reason, detail: e.message };
    if ((e as Error).name === "NotSupportedError") return { state: "unsupported" };
    return { state: "fail", reason: "error", detail: (e as Error).message || String(e) };
  }
}
