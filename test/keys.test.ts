import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, createSign, generateKeyPairSync, generatePrimeSync, type KeyObject } from "node:crypto";
import { inspectKeys, rsaFlaws, MAX_KEYS, type KeyReport } from "../src/keys.ts";
import { verifyJws } from "../src/core.ts";
import { setLang, translateError } from "../src/i18n.ts";

type Json = Record<string, unknown>;
const pem = (label: string, der: Uint8Array): string => `-----BEGIN ${label}-----\n${Buffer.from(der).toString("base64")}\n-----END ${label}-----`;
const spki = (key: KeyObject): string => key.export({ type: "spki", format: "pem" }).toString();
const jwkOf = (key: KeyObject): Json => key.export({ format: "jwk" }) as Json;
const b64u = (hex: string): string => Buffer.from(hex.length % 2 ? `0${hex}` : hex, "hex").toString("base64url");
const num = (n: bigint): string => b64u(n.toString(16));
const fx = (n: string): string => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), "utf8").trim();

async function one(input: string | object): Promise<KeyReport> {
  const { keys } = await inspectKeys(typeof input === "string" ? input : JSON.stringify(input));
  assert.equal(keys.length, 1);
  if ("error" in keys[0]!) throw new Error(keys[0].error);
  return keys[0]!;
}
const codes = async (input: string | object): Promise<string[]> => (await one(input)).problems.map((p) => p.code);

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
const ec = (namedCurve: string): KeyObject => generateKeyPairSync("ec", { namedCurve }).publicKey;
const p256 = ec("P-256");

test("sound keys of every type pass, with the right name, size and SPKI fingerprint", async () => {
  const keys: [KeyObject, string, number][] = [
    [rsa, "RSA", 2048], [generateKeyPairSync("rsa", { modulusLength: 3072 }).publicKey, "RSA", 3072],
    [p256, "P-256", 256], [ec("P-384"), "P-384", 384], [ec("P-521"), "P-521", 521], [ec("secp256k1"), "secp256k1", 256],
    [generateKeyPairSync("ed25519").publicKey, "Ed25519", 255], [generateKeyPairSync("x25519").publicKey, "X25519", 255],
  ];
  for (const [key, name, bits] of keys) {
    const spkiSha256 = createHash("sha256").update(key.export({ type: "spki", format: "der" })).digest("hex");
    const fromPem = await one(spki(key)), fromJwk = await one(jwkOf(key));
    assert.deepEqual([fromPem.name, fromPem.bits, fromPem.spkiSha256, fromPem.problems], [name, bits, spkiSha256, []]);
    assert.deepEqual({ ...fromJwk, source: "spki" }, fromPem, `${name}: a JWK and a PEM of one key give one report`);
  }
});

test("thumbprints match the examples in RFC 7638 and RFC 8037", async () => {
  const n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W"
    + "-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrd"
    + "kt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
  assert.equal((await one({ kty: "RSA", n, e: "AQAB", alg: "RS256", kid: "2011-04-29" })).thumbprint, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
  assert.equal((await one({ kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" })).thumbprint, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
});

test("PKCS#1, certificates and several keys at once", async () => {
  const pkcs1 = rsa.export({ type: "pkcs1", format: "pem" }).toString();
  const { keys } = await inspectKeys([pkcs1, fx("rsa-v3.crt"), fx("ec-v1.crt"), spki(p256)].join("\n"));
  assert.deepEqual(keys.map((k) => ("error" in k ? k.error : [k.source, k.name, k.problems.length])),
    [["pkcs1", "RSA", 0], ["certificate", "RSA", 0], ["certificate", "P-256", 0], ["spki", "P-256", 0]]);
  assert.equal((keys[0] as KeyReport).spkiSha256, (await one(spki(rsa))).spkiSha256);
  const many = await inspectKeys(JSON.stringify({ keys: Array.from({ length: MAX_KEYS + 3 }, (_, i) => ({ ...jwkOf(p256), kid: `k${i}` })) }));
  assert.deepEqual([many.keys.length, many.skipped], [MAX_KEYS, 3]);
});

const prime = (bits: number): bigint => generatePrimeSync(bits, { bigint: true });
function nextPrime(n: bigint): bigint {
  const isPrime = (c: bigint): boolean => { // Fermat's test is plenty for random candidates
    let r = 1n;
    for (let e = c - 1n, b = 2n; e; e >>= 1n, b = (b * b) % c) if (e & 1n) r = (r * b) % c;
    return r === 1n;
  };
  for (n += 2n; !isPrime(n); n += 2n);
  return n;
}
const rsaJwk = (n: bigint, e = 65_537n): Json => ({ kty: "RSA", n: num(n), e: num(e) });

test("weak RSA moduli are recognised, each for its own reason", async () => {
  const p = prime(1024), q = nextPrime(p);
  assert.deepEqual(await codes(rsaJwk(p * p)), ["square"]);
  assert.deepEqual(await codes(rsaJwk(p * q)), ["close-primes"]);
  assert.deepEqual(await codes(rsaJwk(65_521n * prime(2040))), ["small-factor"]);
  assert.deepEqual(await codes(rsaJwk(2n * prime(2047))), ["small-factor"]);
  assert.deepEqual(await codes(generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey.export({ format: "jwk" })), ["small-rsa"]);
  // Primes that differ in their top half only are far apart: Fermat's method must not claim them.
  assert.deepEqual(await codes(rsaJwk(p * nextPrime(p ^ (1n << 600n)))), []);
  for (const n of [0n, 1n, 2n, 15n]) assert.ok((await codes(rsaJwk(n))).includes("small-factor"), String(n));
  assert.throws(() => rsaFlaws(new Uint8Array(2049).fill(255)), /over 16384 bits/);
});

test("the slowest checks stay short even for the largest modulus", () => {
  // no small factor, so that every check runs to its end
  let ms = 0, found: string[];
  do {
    const n = crypto.getRandomValues(new Uint8Array(2048));
    n[0]! |= 128; n[2047]! |= 1;
    const t = performance.now();
    found = rsaFlaws(n).map((f) => f.code);
    ms = performance.now() - t;
  } while (found.includes("small-factor"));
  assert.deepEqual(found, []);
  assert.ok(ms < 5000, `${ms} ms`);
});

test("RSA exponents: 1, 0 and even ones are broken, other odd ones are only a note", async () => {
  const { n } = jwkOf(rsa);
  for (const e of ["AQ", "AA", "Ag", "AQAA"]) assert.deepEqual(await codes({ kty: "RSA", n, e }), ["broken-exponent"], e);
  const three = await one({ kty: "RSA", n, e: "Aw" });
  assert.deepEqual(three.problems, [{ bad: false, code: "odd-exponent", e: "3" }]);
  assert.deepEqual((await one({ kty: "RSA", n, e: num((1n << 300n) + 1n) })).problems, [{ bad: false, code: "odd-exponent", e: "≈ 2^300" }]);
});

test("points off the curve, in every encoding", async () => {
  for (const crv of ["P-256", "P-384", "P-521", "secp256k1"]) {
    const jwk = jwkOf(ec(crv)) as { x: string; y: string };
    const y = Buffer.from(jwk.y, "base64url"); y[y.length - 1]! ^= 1;
    assert.deepEqual(await codes({ ...jwk, y: y.toString("base64url") }), ["off-curve"], crv);
    assert.deepEqual(await codes({ ...jwk, x: jwk.y, y: jwk.x }), ["off-curve"], crv);
  }
  // A coordinate as large as the field prime stands for a smaller one; the standard forbids that.
  assert.ok((await codes({ kty: "EC", crv: "P-256", x: num(2n ** 256n - 1n), y: num(2n ** 256n - 1n) })).includes("off-curve"));
  const der = Buffer.from(spki(p256).split("\n").slice(1, -2).join(""), "base64");
  der[der.length - 1]! ^= 1;
  assert.deepEqual(await codes(pem("PUBLIC KEY", der)), ["off-curve"]);
});

test("compressed EC points are read, and half of all x-coordinates have none", async () => {
  const full = p256.export({ type: "spki", format: "der" });
  const point = full.subarray(-65);
  const compress = (x: Uint8Array, odd: number): string =>
    pem("PUBLIC KEY", Buffer.concat([Buffer.from("3039301306072a8648ce3d020106082a8648ce3d030107032200", "hex"), Buffer.from([2 + odd]), x]));
  const r = await one(compress(point.subarray(1, 33), point[64]! & 1));
  assert.deepEqual([r.problems, r.thumbprint], [[], (await one(spki(p256))).thumbprint]);
  let off = 0;
  for (let i = 0; i < 40; i++) off += (await codes(compress(createHash("sha256").update(String(i)).digest(), 0))).length;
  assert.ok(off > 5 && off < 35, String(off));
});

test("Curve25519: tiny-order points and encodings that are no point", async () => {
  const okp = (crv: string, v: bigint): Json => ({ kty: "OKP", crv, x: Buffer.from(v.toString(16).padStart(64, "0"), "hex").reverse().toString("base64url") });
  const p = 2n ** 255n - 19n;
  // y = 1 and -1 have order 1 and 2, y = 0 has order 4; u = 0, 1 and -1 are their relatives on Curve25519
  for (const y of [1n, p - 1n, 0n]) assert.deepEqual(await codes(okp("Ed25519", y)), ["small-order"], String(y));
  for (const u of [0n, 1n, p - 1n]) assert.deepEqual(await codes(okp("X25519", u)), ["small-order"], String(u));
  assert.deepEqual(await codes(okp("Ed25519", p + 1n)), ["off-curve"]);
  assert.deepEqual(await codes(okp("Ed25519", 2n)), ["off-curve"]);
  assert.deepEqual(await codes(okp("X25519", 9n)), []); // the base point
});

test("an algorithm or use that does not fit the key", async () => {
  const r = jwkOf(rsa), e = jwkOf(p256), x = jwkOf(generateKeyPairSync("x25519").publicKey), ed = jwkOf(generateKeyPairSync("ed25519").publicKey);
  for (const good of [
    { ...r, alg: "RS256", use: "sig", key_ops: ["verify"] }, { ...r, alg: "PS512" }, { ...r, alg: "RSA-OAEP-256", use: "enc", key_ops: ["encrypt"] },
    { ...e, alg: "ES256", use: "sig" }, { ...e, alg: "ECDH-ES", use: "enc" }, { ...x, alg: "ECDH-ES+A256KW", use: "enc" },
    { ...ed, alg: "EdDSA", use: "sig" }, { ...ed, alg: "Ed25519" }, { ...r, use: "something of our own" },
  ]) assert.deepEqual(await codes(good), [], JSON.stringify({ ...good, n: "" }));
  for (const [key, code] of [
    [{ ...e, alg: "ES384" }, "wrong-alg"], [{ ...e, alg: "RS256" }, "wrong-alg"], [{ ...r, alg: "HS256" }, "wrong-alg"], [{ ...r, alg: "none" }, "wrong-alg"],
    [{ ...x, alg: "EdDSA" }, "wrong-alg"], [{ ...r, alg: "RS1" }, "unknown-alg"], [{ ...r, alg: "constructor" }, "unknown-alg"],
    [{ ...e, alg: "ES256", use: "enc" }, "mixed-use"], [{ ...x, use: "sig" }, "mixed-use"], [{ ...ed, use: "enc" }, "mixed-use"],
    [{ ...r, use: "sig", key_ops: ["encrypt"] }, "mixed-use"], [{ ...r, key_ops: ["verify", "encrypt"] }, "mixed-use"],
  ] as const) assert.deepEqual(await codes(key), [code], JSON.stringify({ ...key, n: "" }));
  const set = await inspectKeys(JSON.stringify({ keys: [{ ...e, kid: "a" }, { ...jwkOf(ec("P-256")), kid: "a" }, { ...r, kid: "a" }] }));
  assert.deepEqual(set.keys.map((k) => ("error" in k ? k.error : k.problems.map((q) => q.code))), [["duplicate-kid"], ["duplicate-kid"], []]);
});

test("padded numbers are noted, and the thumbprint is of the correct form", async () => {
  const jwk = jwkOf(rsa) as { n: string };
  const padded = { ...jwk, n: Buffer.concat([Buffer.from([0]), Buffer.from(jwk.n, "base64url")]).toString("base64url") };
  const r = await one(padded);
  assert.deepEqual(r.problems, [{ bad: false, code: "encoding" }]);
  assert.equal(r.thumbprint, (await one(jwk)).thumbprint);
});

test("private keys and shared secrets are refused, wherever they are", async () => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = privateKey.export({ format: "jwk" }) as Json;
  const { d: _d, ...withoutD } = jwk; // the primes alone are the private key
  for (const text of [
    privateKey.export({ type: "pkcs8", format: "pem" }).toString(), privateKey.export({ type: "pkcs1", format: "pem" }).toString(),
    privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "x" }).toString(),
    `${spki(rsa)}\n-----BEGIN OPENSSH PRIVATE KEY-----\nAA==\n-----END OPENSSH PRIVATE KEY-----`, "PuTTY-User-Key-File-3: ssh-ed25519",
    JSON.stringify(jwk), JSON.stringify(withoutD), JSON.stringify({ keys: [jwkOf(rsa), jwk] }),
  ]) await assert.rejects(inspectKeys(text), /never paste a private key/, text.slice(0, 40));
  await assert.rejects(inspectKeys('{"kty":"oct","k":"AAAA"}'), /shared secret, not a public key/);
  await assert.rejects(inspectKeys(JSON.stringify({ keys: [jwkOf(rsa), { kty: "oct", k: "AAAA" }] })), /mixes shared secrets/);
});

test("what cannot be read is reported in both languages, and does not hide the other keys", async () => {
  setLang("tr");
  try {
    for (const [text, message] of [
      ["", /enter a public key/], ["hello", /not a public key/], ["{", /not valid JSON/], ['{"keys":[]}', /empty/], ['{"keys":[null]}', /not a key/],
    ] as const) {
      await assert.rejects(inspectKeys(text), (e: Error) => message.test(e.message) && translateError(e.message) !== e.message, text);
    }
    const explicit = generateKeyPairSync("ec", { namedCurve: "P-256", paramEncoding: "explicit" }).publicKey;
    const bad: [object | string, RegExp][] = [
      [spki(explicit), /its own curve/], [spki(generateKeyPairSync("ed448").publicKey), /1\.3\.101\.113 are not supported/],
      [spki(generateKeyPairSync("dsa", { modulusLength: 1024, divisorLength: 160 }).publicKey), /not supported/],
      [{ kty: "EC", crv: "P-192", x: "AA", y: "AA" }, /EC P-192 are not supported/], [{ kty: "EC", crv: "toString" }, /not supported/], [{}, /not supported/],
      [{ kty: "RSA", e: "AQAB" }, /no valid n/], [{ kty: "RSA", n: "AQ=", e: "AQAB" }, /no valid n/], [{ kty: "OKP", crv: "Ed25519", x: "AAAA" }, /no valid x/],
      [{ ...jwkOf(p256), x: "A".repeat(44).replace(/^A/, "B") }, /no valid x/],
      [pem("PUBLIC KEY", new Uint8Array([0x30, 0])), /malformed/], ["-----BEGIN PUBLIC KEY-----\n*\n-----END PUBLIC KEY-----", /not valid base64/],
    ];
    for (const [input, message] of bad) {
      await assert.rejects(one(input), (e: Error) => message.test(e.message) && translateError(e.message) !== e.message, JSON.stringify(input));
    }
    const { keys } = await inspectKeys(JSON.stringify({ keys: [{ kty: "AKP" }, jwkOf(p256)] }));
    assert.deepEqual(keys.map((k) => "error" in k), [true, false]);
  } finally {
    setLang("en");
  }
});

test("damaged DER never passes as the same key, and never fails with an internal error", async () => {
  setLang("tr");
  try {
    for (const key of [p256, generateKeyPairSync("ed25519").publicKey, generateKeyPairSync("rsa", { modulusLength: 512 }).publicKey]) {
      const der = key.export({ type: "spki", format: "der" });
      const good = await one(spki(key));
      const copies = [...Array(der.length).keys()].flatMap((i) => [der.subarray(0, i), Buffer.from(der.map((b, j) => (i === j ? b ^ (1 << (i % 8)) : b)))]);
      for (const copy of [...copies, Buffer.concat([der, Buffer.from([0])])]) {
        const [r] = (await inspectKeys(pem("PUBLIC KEY", copy)).catch((e: Error) => ({ keys: [{ source: "spki" as const, error: e.message }] }))).keys;
        if ("error" in r!) assert.notEqual(translateError(r.error), r.error, r.error);
        else assert.notEqual(r!.spkiSha256, good.spkiSha256);
      }
    }
    // the same key with its outer length written in two bytes
    const der = p256.export({ type: "spki", format: "der" });
    await assert.rejects(one(pem("PUBLIC KEY", Buffer.concat([Buffer.from([0x30, 0x81, der[1]!]), der.subarray(2)]))), /malformed/);
    for (const name of ["rsa-v3.crt", "ec-v1.crt"]) {
      const der = Buffer.from(fx(name).split("\n").slice(1, -1).join(""), "base64");
      for (let i = 1; i < der.length; i += 3) {
        const [r] = (await inspectKeys(pem("CERTIFICATE", der.subarray(0, i)))).keys;
        if ("error" in r!) assert.notEqual(translateError(r.error), r.error, r.error);
      }
    }
  } finally {
    setLang("en");
  }
});

test("a JWT verified with a key like that is refused or comes with a warning", async () => {
  const part = (o: object): string => Buffer.from(JSON.stringify(o)).toString("base64url");
  const p = prime(1024), q = nextPrime(p), n = p * q;
  const inverse = (a: bigint, m: bigint): bigint => { let [r0, r1, s0, s1] = [a, m, 1n, 0n]; while (r1) { const k = r0 / r1; [r0, r1, s0, s1] = [r1, r0 - k * r1, s1, s0 - k * s1]; } return ((s0 % m) + m) % m; };
  const d = inverse(65_537n, (p - 1n) * (q - 1n));
  const { createPrivateKey } = await import("node:crypto");
  const key = createPrivateKey({ format: "jwk", key: { ...rsaJwk(n), d: num(d), p: num(p), q: num(q), dp: num(d % (p - 1n)), dq: num(d % (q - 1n)), qi: num(inverse(q, p)) } as never });
  const head = `${part({ alg: "RS256" })}.${part({ sub: "1" })}`;
  const token = `${head}.${createSign("SHA256").update(head).sign(key).toString("base64url")}`;
  assert.deepEqual(await verifyJws(token, spki(createPublicKey(key))), { valid: true, alg: "RS256", weaknesses: ["factorable"] });

  // The neutral element as an Ed25519 key: S = 0 with R = the same point "signs" every message.
  const neutral = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]);
  const forged = `${part({ alg: "EdDSA" })}.${part({ admin: true })}.${Buffer.concat([neutral, Buffer.alloc(32)]).toString("base64url")}`;
  await assert.rejects(verifyJws(forged, JSON.stringify({ kty: "OKP", crv: "Ed25519", x: neutral.toString("base64url") })), /anyone can sign|does not fit/);
});
