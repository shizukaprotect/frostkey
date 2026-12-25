import { test } from "node:test";
import assert from "node:assert/strict";
import { isRoca, verifyJws, verifyJwt } from "../src/core.ts";

const enc = new TextEncoder();
const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const part = (o: object) => b64u(enc.encode(JSON.stringify(o)));

async function sign(alg: string, signer: (data: Uint8Array) => Promise<ArrayBuffer>) {
  const head = `${part({ alg, typ: "JWT" })}.${part({ sub: "1", name: "Shizuka" })}`;
  return `${head}.${b64u(new Uint8Array(await signer(enc.encode(head))))}`;
}
async function spkiPem(key: CryptoKey) {
  const der = Buffer.from(await crypto.subtle.exportKey("spki", key)).toString("base64");
  return `-----BEGIN PUBLIC KEY-----\n${der.match(/.{1,64}/g)!.join("\n")}\n-----END PUBLIC KEY-----`;
}
const tamper = (t: string) => { const p = t.split("."); p[1] = part({ sub: "1", name: "Mallory" }); return p.join("."); };

const SECRET = "a shared secret that is long enough, even for HS512, at 64 bytes!!";
for (const bits of [256, 384, 512]) {
  test(`HS${bits}: right secret valid, wrong secret and tampered invalid`, async () => {
    const key = await crypto.subtle.importKey("raw", enc.encode(SECRET), { name: "HMAC", hash: `SHA-${bits}` }, false, ["sign"]);
    const t = await sign(`HS${bits}`, (d) => crypto.subtle.sign("HMAC", key, d));
    assert.deepEqual(await verifyJwt(t, SECRET), { valid: true, alg: `HS${bits}`, weaknesses: [], mismatches: [] });
    assert.equal((await verifyJwt(t, "wrong")).valid, false);
    assert.equal((await verifyJwt(tamper(t), SECRET)).valid, false);
  });
}

const asym: [string, RsaHashedKeyGenParams | EcKeyGenParams | Algorithm, AlgorithmIdentifier | RsaPssParams | EcdsaParams][] = [
  ["RS256", { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, "RSASSA-PKCS1-v1_5"],
  ["PS384", { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-384" }, { name: "RSA-PSS", saltLength: 48 }],
  ["ES256", { name: "ECDSA", namedCurve: "P-256" }, { name: "ECDSA", hash: "SHA-256" }],
  ["ES384", { name: "ECDSA", namedCurve: "P-384" }, { name: "ECDSA", hash: "SHA-384" }],
  ["ES512", { name: "ECDSA", namedCurve: "P-521" }, { name: "ECDSA", hash: "SHA-512" }],
  ["EdDSA", { name: "Ed25519" }, "Ed25519"],
];
for (const [alg, gen, params] of asym) {
  test(`${alg}: PEM and JWK keys; tampered and other key invalid`, async () => {
    const kp = (await crypto.subtle.generateKey(gen, true, ["sign", "verify"])) as CryptoKeyPair;
    const other = (await crypto.subtle.generateKey(gen, true, ["sign", "verify"])) as CryptoKeyPair;
    const t = await sign(alg, (d) => crypto.subtle.sign(params, kp.privateKey, d));
    assert.equal((await verifyJwt(t, await spkiPem(kp.publicKey))).valid, true);
    const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    assert.equal((await verifyJwt(t, JSON.stringify(jwk))).valid, true);
    assert.equal((await verifyJwt(tamper(t), await spkiPem(kp.publicKey))).valid, false);
    assert.equal((await verifyJwt(t, await spkiPem(other.publicKey))).valid, false);
  });
}

test("refuses alg none, algorithm confusion and private keys", async () => {
  const none = `${part({ alg: "none" })}.${part({ sub: "1" })}.`;
  await assert.rejects(verifyJwt(none, "x"), /unsigned/);
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pem = await spkiPem(kp.publicKey);
  // attacker signs HS256 with the public key text as the HMAC secret
  const hk = await crypto.subtle.importKey("raw", enc.encode(pem), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const forged = await sign("HS256", (d) => crypto.subtle.sign("HMAC", hk, d));
  await assert.rejects(verifyJwt(forged, pem), /algorithm confusion/);
  const es = await sign("ES256", (d) => crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, d));
  await assert.rejects(verifyJwt(es, "just-a-secret"), /needs a public key/);
  const priv = JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey));
  await assert.rejects(verifyJwt(es, priv), /private key/);
  await assert.rejects(verifyJwt(es, "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"), /private key/);
});

// ---- certificates, PKCS#1, JWKS and expected claims ----
import { readFileSync } from "node:fs";
import { generateKeyPairSync, createSign } from "node:crypto";
const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), "utf8").trim();

test("X.509 certificates (v3 and v1) verify their tokens; a different certificate does not", async () => {
  assert.equal((await verifyJwt(fx("rsa-v3.jwt"), fx("rsa-v3.crt"))).valid, true);
  assert.equal((await verifyJwt(fx("ec-v1.jwt"), fx("ec-v1.crt"))).valid, true);
  await assert.rejects(verifyJwt(fx("ec-v1.jwt"), fx("rsa-v3.crt")), /does not fit ES256/);
  await assert.rejects(verifyJwt(fx("rsa-v3.jwt"), "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----"), /malformed/);
});

test("PKCS#1 RSA public keys are accepted", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const head = `${part({ alg: "RS256" })}.${part({ sub: "1" })}`;
  const sig = createSign("SHA256").update(head).sign(privateKey).toString("base64url");
  const pkcs1 = publicKey.export({ type: "pkcs1", format: "pem" }).toString();
  assert.match(pkcs1, /BEGIN RSA PUBLIC KEY/);
  assert.equal((await verifyJwt(`${head}.${sig}`, pkcs1)).valid, true);
});

test("JWKS: the key is chosen by kid; alg and use are enforced", async () => {
  const k1 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const k2 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = async (k: CryptoKeyPair, kid: string, extra = {}) => ({ ...(await crypto.subtle.exportKey("jwk", k.publicKey)), kid, ...extra });
  const signWith = async (k: CryptoKeyPair, header: object) => {
    const head = `${part(header)}.${part({ sub: "1" })}`;
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.privateKey, enc.encode(head)));
    return `${head}.${b64u(sig)}`;
  };
  const jwks = JSON.stringify({ keys: [await jwk(k1, "a"), await jwk(k2, "b")] });
  assert.equal((await verifyJwt(await signWith(k2, { alg: "ES256", kid: "b" }), jwks)).valid, true);
  assert.equal((await verifyJwt(await signWith(k2, { alg: "ES256", kid: "a" }), jwks)).valid, false);
  await assert.rejects(verifyJwt(await signWith(k1, { alg: "ES256", kid: "zzz" }), jwks), /no key in the JWKS has kid zzz/);
  await assert.rejects(verifyJwt(await signWith(k1, { alg: "ES256" }), jwks), /no kid/);
  await assert.rejects(verifyJwt(await signWith(k1, { alg: "ES256" }), JSON.stringify(await jwk(k1, "a", { use: "enc" }))), /not for signatures/);
  await assert.rejects(verifyJwt(await signWith(k1, { alg: "ES256" }), JSON.stringify(await jwk(k1, "a", { alg: "ES384" }))), /for ES384, not ES256/);
});

test("expected iss and aud are reported when they do not match", async () => {
  const t = fx("rsa-v3.jwt"), key = fx("rsa-v3.crt");
  assert.deepEqual((await verifyJwt(t, key, { iss: "https://issuer.example", aud: "frostkey" })).mismatches, []);
  assert.deepEqual((await verifyJwt(t, key, { iss: "https://evil.example", aud: "nobody" })).mismatches, [
    { claim: "iss", expected: "https://evil.example", actual: "https://issuer.example" },
    { claim: "aud", expected: "nobody", actual: "frostkey, other" },
  ]);
});

// ---- strict encoding and weak keys ----
async function hs256(secret: string, payload = part({ sub: "1" }), header = part({ alg: "HS256" })) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const head = `${header}.${payload}`;
  return `${head}.${b64u(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(head))))}`;
}

test("only one spelling of a signature is accepted", async () => {
  const token = await hs256(SECRET);
  const [h, p, sig] = token.split(".") as [string, string, string];
  assert.equal((await verifyJws(token, SECRET)).valid, true);
  // 32 bytes leave two unused bits in the last character: the next letter decodes to the same bytes.
  const last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const sibling = sig.slice(0, -1) + last[last.indexOf(sig.at(-1)!) + 1]!;
  assert.deepEqual(Buffer.from(sibling, "base64url"), Buffer.from(sig, "base64url"));
  for (const bad of [`${sig}=`, `${sig.slice(0, 5)} ${sig.slice(5)}`, `${sig.slice(0, 5)}\n${sig.slice(5)}`, sibling]) {
    await assert.rejects(verifyJws(`${h}.${p}.${bad}`, SECRET), /strict base64url/, JSON.stringify(bad));
  }
  // Correctly signed, but the signed text itself is not base64url.
  await assert.rejects(verifyJws(await hs256(SECRET, `${p}==`), SECRET), /strict base64url/);
  await assert.rejects(verifyJws(await hs256(SECRET, p, `${h.slice(0, 4)} ${h.slice(4)}`), SECRET), /base64url/);
});

test("a short secret is reported, and one of the right length is not", async () => {
  assert.deepEqual((await verifyJwt(await hs256("x".repeat(31)), "x".repeat(31))).weaknesses, ["short-secret"]);
  assert.deepEqual((await verifyJwt(await hs256("x".repeat(32)), "x".repeat(32))).weaknesses, []);
});

test("RSA keys: 1024 bits is reported, 2048 is not, an exponent of 1 or an even one is refused", async () => {
  for (const [modulusLength, weaknesses] of [[1024, ["small-rsa"]], [2048, []]] as const) {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength });
    const head = `${part({ alg: "RS256" })}.${part({ sub: "1" })}`;
    const token = `${head}.${createSign("SHA256").update(head).sign(privateKey).toString("base64url")}`;
    const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
    assert.deepEqual(await verifyJwt(token, pem), { valid: true, alg: "RS256", weaknesses, mismatches: [] });
    // 1, 2, 65536, and 1 behind a leading zero byte
    for (const e of ["AQ", "Ag", "AQAA", "AAE"]) {
      const jwk = { ...publicKey.export({ format: "jwk" }), e };
      await assert.rejects(verifyJwt(token, JSON.stringify(jwk)), /exponent is unusable|does not fit/, e);
    }
  }
});

test("the ROCA fingerprint is found in a modulus built that way, and not in sound ones", () => {
  // Powers of 65537 modulo a product of the small primes look like the flawed library's output.
  const m = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109,
    113, 127, 131, 137, 139, 149, 151, 157].reduce((a, p) => a * BigInt(p), 1n);
  let n = 1n;
  for (let i = 0; i < 1234; i++) n = (n * 65_537n) % m;
  const bytes = (x: bigint) => { const h = x.toString(16); return Uint8Array.from(Buffer.from(h.length % 2 ? `0${h}` : h, "hex")); };
  assert.equal(isRoca(bytes(n + m * 98_765_432_109n)), true);
  assert.equal(isRoca(bytes(n + m * 98_765_432_109n + 2n)), false);
  for (let i = 0; i < 200; i++) assert.equal(isRoca(crypto.getRandomValues(new Uint8Array(256))), false);
});

test("ambiguous key sets and keys for another purpose are refused", async () => {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const { key_ops: _ops, ext: _ext, ...ec } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const head = `${part({ alg: "ES256", kid: "a" })}.${part({ sub: "1" })}`;
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, enc.encode(head));
  const token = `${head}.${b64u(new Uint8Array(sig))}`;
  const check = (key: object) => verifyJwt(token, JSON.stringify(key));
  assert.equal((await check({ keys: [{ ...ec, kid: "a" }] })).valid, true);
  await assert.rejects(check({ keys: [{ ...ec, kid: "a" }, { ...ec, kid: "a" }] }), /several keys/);
  assert.equal((await check({ keys: [{ kty: "RSA", n: "AQAB", e: "AQAB", kid: "a" }, { ...ec, kid: "a" }] })).valid, true);
  assert.equal((await check({ ...ec, use: "sig", alg: "ES256", key_ops: ["verify"], ext: false })).valid, true);
  await assert.rejects(check({ keys: [{ ...ec, kid: "a" }, { kty: "oct", k: "AAAA", kid: "b" }] }), /mixes shared secrets/);
  await assert.rejects(check({ ...ec, key_ops: ["deriveBits"] }), /not for signatures/);
});
