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
    assert.deepEqual(await verifyJwt(t, "s3cret"), { valid: true, alg: `HS${bits}` });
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
