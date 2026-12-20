import { test } from "node:test";
import assert from "node:assert/strict";
import {
  digest, encryptText, decryptText, generatePassword, analyzePassword,
  crackTime, decodeJwt, CHARSETS, toBase64,
} from "../src/core.ts";

const FAST = 1_000; // keep PBKDF2 cheap in tests

test("digest matches known SHA vectors", async () => {
  assert.equal(await digest("SHA-256", "abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(await digest("SHA-1", ""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
  await assert.rejects(digest("MD5", "x"), /unsupported/);
});

test("encrypt/decrypt round trip, with unicode", async () => {
  const msg = "Gizli mesaj — şifreli ❄️";
  const p = await encryptText(msg, "correct horse", FAST);
  assert.match(p, /^FK1\./);
  assert.equal(await decryptText(p, "correct horse", FAST), msg);
});

test("every encryption uses a fresh salt and IV", async () => {
  const a = await encryptText("same", "pw", FAST);
  const b = await encryptText("same", "pw", FAST);
  assert.notEqual(a, b);
});

test("wrong password and tampering are rejected", async () => {
  const p = await encryptText("secret", "pw", FAST);
  await assert.rejects(decryptText(p, "nope", FAST), /wrong password/);
  const body = Buffer.from(p.slice(4), "base64");
  body[body.length - 1] ^= 1;
  await assert.rejects(decryptText(`FK1.${body.toString("base64")}`, "pw", FAST), /tampered/);
  await assert.rejects(decryptText("hello", "pw", FAST), /not a FrostKey/);
  await assert.rejects(decryptText(`FK1.${toBase64(new Uint8Array(10))}`, "pw", FAST), /truncated/);
});

test("generated passwords honour length and include every set", () => {
  for (let i = 0; i < 200; i++) {
    const pw = generatePassword(16);
    assert.equal(pw.length, 16);
    for (const set of Object.values(CHARSETS)) assert.ok([...pw].some((c) => set.includes(c)), pw);
  }
  assert.match(generatePassword(8, ["digits"]), /^\d{8}$/);
  assert.throws(() => generatePassword(10, []), /at least one/);
});

test("strength analysis ranks passwords sensibly", () => {
  assert.equal(analyzePassword("password").score, 0);
  assert.equal(analyzePassword("aaaa1234").score, 0);
  assert.ok(analyzePassword("Tr0ub4dor&3").score >= 2);
  assert.equal(analyzePassword(generatePassword(24)).score, 4);
  assert.equal(analyzePassword("").label, "empty");
});

test("crack time formatting", () => {
  assert.equal(crackTime(10), "instant");
  assert.equal(crackTime(200), "centuries+");
  assert.match(crackTime(50), /hours|minutes|days/);
});

test("JWT decoding and warnings", () => {
  const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const t = `${b64u({ alg: "none", typ: "JWT" })}.${b64u({ sub: "42", exp: 1 })}.`;
  const r = decodeJwt(t);
  assert.equal(r.payload.sub, "42");
  assert.ok(r.warnings.some((w) => w.includes("unsigned")));
  assert.ok(r.warnings.some((w) => w.includes("expired")));
  assert.throws(() => decodeJwt("a.b"), /three/);
});
