// Regression tests for the fixes from the December 2026 security review (CHANGELOG 1.8.1).
import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyJwt, encryptText, decryptText } from "../src/core.ts";
import { encryptAge, openAge, constantTimeEqual } from "../src/age.ts";
import { encryptStream, openEncrypted, bytesSource } from "../src/files.ts";
import { useCostGuard, isHeavy, type CostSettings } from "../src/kdf.ts";

const enc = new TextEncoder();
const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const part = (o: object) => b64u(enc.encode(JSON.stringify(o)));
async function collect(it: AsyncIterable<Uint8Array>): Promise<Uint8Array<ArrayBuffer>> {
  const parts: Uint8Array[] = [];
  for await (const p of it) parts.push(p);
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

test("F5: a JWT with a crit header is refused even when the signature is valid", async () => {
  const secret = "a-long-random-shared-secret-for-tests";
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const head = `${part({ alg: "HS256", typ: "JWT", crit: ["b64"], b64: false })}.${part({ sub: "1" })}`;
  const token = `${head}.${b64u(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(head))))}`;
  await assert.rejects(verifyJwt(token, secret), /crit/);
});

test("F6: a certificate whose length bytes run past the end is malformed, not misread", async () => {
  // SEQUENCE with a 4-byte long-form length but only one length byte present
  const der = new Uint8Array([0x30, 0x84, 0x01]);
  const pem = `-----BEGIN CERTIFICATE-----\n${Buffer.from(der).toString("base64")}\n-----END CERTIFICATE-----`;
  const head = `${part({ alg: "RS256" })}.${part({ sub: "1" })}`;
  await assert.rejects(verifyJwt(`${head}.${b64u(new Uint8Array(256))}`, pem), /certificate is malformed/);
});

test("F10: constantTimeEqual", () => {
  assert.equal(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])), true);
  assert.equal(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])), false);
  assert.equal(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3])), false);
});

test("F4: isHeavy marks only settings well above FrostKey's own", () => {
  assert.equal(isHeavy({ id: "argon2id", m: 19_456, t: 2, p: 1 }), false);
  assert.equal(isHeavy({ id: "argon2id", m: 262_144, t: 10, p: 1 }), true);
  assert.equal(isHeavy({ id: "pbkdf2", iterations: 600_000 }), false);
  assert.equal(isHeavy({ id: "pbkdf2", iterations: 10_000_000 }), true);
  assert.equal(isHeavy({ id: "scrypt", logN: 18 }), false);
  assert.equal(isHeavy({ id: "scrypt", logN: 19 }), true);
});

test("F4: the cost guard can refuse heavy settings before any key derivation", async () => {
  const seen: CostSettings[] = [];
  useCostGuard((k) => { seen.push(k); return false; });
  try {
    // light settings never reach the guard
    const light = await encryptText("hi", "pw", { id: "argon2id", m: 8192, t: 1, p: 1 });
    assert.equal(await decryptText(light, "pw"), "hi");
    assert.equal(seen.length, 0);

    // heavy PBKDF2 text payload: refused, guard saw it
    const heavy = await encryptText("hi", "pw", { id: "pbkdf2", iterations: 2_000_001 });
    await assert.rejects(decryptText(heavy, "pw"), /cancelled/);
    assert.deepEqual(seen.at(-1), { id: "pbkdf2", iterations: 2_000_001 });

    // heavy FKF2 file
    const file = await collect(encryptStream(bytesSource(new Uint8Array(10)), "a.txt", "pw", { kdf: { id: "pbkdf2", iterations: 3_000_000 } }));
    await assert.rejects(openEncrypted(bytesSource(file), "pw"), /cancelled/);

    // age header asking for log2 N = 19 (edit a light file's header; the guard runs before the MAC check)
    const age = await collect(encryptAge(bytesSource(new Uint8Array(4)), "pw", { logN: 10 }));
    const text = new TextDecoder("latin1").decode(age).replace(/(-> scrypt \S+) 10\n/, "$1 19\n");
    await assert.rejects(openAge(bytesSource(new Uint8Array(Buffer.from(text, "latin1"))), "pw"), /cancelled/);
    assert.deepEqual(seen.at(-1), { id: "scrypt", logN: 19 });
  } finally {
    useCostGuard(() => true);
  }
});
