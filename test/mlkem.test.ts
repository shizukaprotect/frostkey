import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { CIPHER_BYTES, PUBLIC_BYTES, decapsulate, encapsulate, isPublicKey, keyPair } from "../src/mlkem.ts";

// Known answers: test/wycheproof.test.ts and the age specification's example in test/age-keys.test.ts.
const random = (n: number): Uint8Array => new Uint8Array(randomBytes(n));

test("both sides get the same secret", () => {
  for (let i = 0; i < 200; i++) {
    const pair = keyPair(random(64)), { secret, ciphertext } = encapsulate(pair.publicKey, random(32));
    assert.equal(pair.publicKey.length, PUBLIC_BYTES);
    assert.equal(ciphertext.length, CIPHER_BYTES);
    assert.deepEqual(decapsulate(pair, ciphertext), secret);
  }
});

test("a changed ciphertext gives another secret, always the same one", () => {
  const pair = keyPair(random(64)), { secret, ciphertext } = encapsulate(pair.publicKey, random(32));
  for (let i = 0; i < CIPHER_BYTES; i += 13) {
    const bad = ciphertext.slice();
    bad[i]! ^= 1 << (i % 8);
    const answer = decapsulate(pair, bad);
    assert.notDeepEqual(answer, secret);
    assert.deepEqual(decapsulate(pair, bad), answer);
  }
});

test("wrong lengths and numbers that are too large are refused", () => {
  const pair = keyPair(random(64)), key = pair.publicKey.slice();
  assert.ok(isPublicKey(key));
  key[1] = 0xff;
  key[2] = 0xff;
  assert.ok(!isPublicKey(key) && !isPublicKey(pair.publicKey.slice(1)));
  assert.throws(() => encapsulate(key, random(32)), RangeError);
  assert.throws(() => encapsulate(pair.publicKey, random(31)), RangeError);
  assert.throws(() => decapsulate(pair, random(CIPHER_BYTES - 1)), RangeError);
  assert.throws(() => keyPair(random(63)), RangeError);
});
