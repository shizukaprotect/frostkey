import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyJwt } from "../src/core.ts";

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

for (const bits of [256, 384, 512]) {
  test(`HS${bits}: right secret valid, wrong secret and tampered invalid`, async () => {
    const key = await crypto.subtle.importKey("raw", enc.encode("s3cret"), { name: "HMAC", hash: `SHA-${bits}` }, false, ["sign"]);
    const t = await sign(`HS${bits}`, (d) => crypto.subtle.sign("HMAC", key, d));
    assert.deepEqual(await verifyJwt(t, "s3cret"), { valid: true, alg: `HS${bits}`, mismatches: [] });
    assert.equal((await verifyJwt(t, "wrong")).valid, false);
    assert.equal((await verifyJwt(tamper(t), "s3cret")).valid, false);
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
