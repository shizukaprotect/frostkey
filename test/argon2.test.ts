import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { argon2id as nobleArgon2id, argon2d as nobleArgon2d, argon2i as nobleArgon2i } from "@noble/hashes/argon2.js";
import { argon2, type Argon2Type } from "./reference/argon2.ts";
import { blake2b, blake2bParts } from "./reference/blake2b.ts";
import { encodeKdf, decodeKdf, DEFAULT_KDF } from "../src/kdf.ts";

test("BLAKE2b matches Node's implementation across lengths", () => {
  for (const len of [0, 1, 63, 64, 127, 128, 129, 1000, 4096]) {
    const d = randomBytes(len);
    assert.equal(Buffer.from(blake2b(d)).toString("hex"), createHash("blake2b512").update(d).digest("hex"), String(len));
  }
  const parts = [randomBytes(5), randomBytes(300)];
  assert.deepEqual(blake2bParts(parts, 48), blake2b(Buffer.concat(parts), 48));
  // known 32-byte digest of "abc"
  assert.equal(Buffer.from(blake2b(Buffer.from("abc"), 32)).toString("hex"), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
});

test("Argon2 matches the RFC 9106 test vectors", () => {
  const P = new Uint8Array(32).fill(1), S = new Uint8Array(16).fill(2), K = new Uint8Array(8).fill(3), X = new Uint8Array(12).fill(4);
  const vectors: Record<Argon2Type, string> = {
    argon2d: "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
    argon2i: "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8",
    argon2id: "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
  };
  for (const [type, hex] of Object.entries(vectors) as [Argon2Type, string][]) {
    const tag = argon2(P, S, { m: 32, t: 3, p: 4, len: 32, type, secret: K, ad: X });
    assert.equal(Buffer.from(tag).toString("hex"), hex, type);
  }
});

test("@noble/hashes (used by the app) matches the RFC 9106 vectors", () => {
  const P = new Uint8Array(32).fill(1), S = new Uint8Array(16).fill(2), K = new Uint8Array(8).fill(3), X = new Uint8Array(12).fill(4);
  const opts = { t: 3, m: 32, p: 4, dkLen: 32, key: K, personalization: X };
  const hex = (u: Uint8Array): string => Buffer.from(u).toString("hex");
  assert.equal(hex(nobleArgon2d(P, S, opts)), "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb");
  assert.equal(hex(nobleArgon2i(P, S, opts)), "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");
  assert.equal(hex(nobleArgon2id(P, S, opts)), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
});

test("@noble/hashes and the independent reference implementation agree", () => {
  for (const [m, t, p] of [[8, 1, 1], [64, 2, 1], [128, 1, 2], [256, 3, 4], [1024, 2, 1]] as const) {
    const pw = crypto.getRandomValues(new Uint8Array(1 + (m % 40))), salt = crypto.getRandomValues(new Uint8Array(16));
    assert.deepEqual(
      Buffer.from(nobleArgon2id(pw, salt, { m, t, p, dkLen: 32 })),
      Buffer.from(argon2(pw, salt, { m, t, p, len: 32, type: "argon2id" })),
      `m=${m} t=${t} p=${p}`,
    );
  }
});

test("Argon2 output depends on every input and supports long tags", () => {
  const base = { m: 64, t: 1, p: 1 } as const;
  const a = argon2(Buffer.from("pw"), Buffer.alloc(16, 1), base);
  assert.notDeepEqual(argon2(Buffer.from("pX"), Buffer.alloc(16, 1), base), a);
  assert.notDeepEqual(argon2(Buffer.from("pw"), Buffer.alloc(16, 2), base), a);
  assert.notDeepEqual(argon2(Buffer.from("pw"), Buffer.alloc(16, 1), { ...base, t: 2 }), a);
  assert.equal(argon2(Buffer.from("pw"), Buffer.alloc(16, 1), { ...base, len: 100 }).length, 100);
  assert.throws(() => argon2(Buffer.from("pw"), Buffer.alloc(4), base), /salt/);
});

test("KDF settings round-trip and absurd values are refused", () => {
  assert.deepEqual(decodeKdf(encodeKdf(DEFAULT_KDF)), DEFAULT_KDF);
  assert.deepEqual(decodeKdf(encodeKdf({ id: "pbkdf2", iterations: 600_000 })), { id: "pbkdf2", iterations: 600_000 });
  for (const bad of [
    { id: "pbkdf2", iterations: 10 } as const,
    { id: "argon2id", m: 1_000_000, t: 2, p: 1 } as const,
    { id: "argon2id", m: 19_456, t: 99, p: 1 } as const,
  ]) assert.throws(() => decodeKdf(encodeKdf(bad)), /unsupported/);
  assert.throws(() => decodeKdf(new Uint8Array([9, 0, 0, 0, 0, 0, 0, 0, 0])), /unsupported/);
});
