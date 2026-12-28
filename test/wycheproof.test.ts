// The vectors are fetched, not kept here: see CONTRIBUTING.md. Without WYCHEPROOF these tests are skipped.
import { test } from "node:test";
import assert from "node:assert/strict";
import { FOLDER, DIFFERENT, answers, cases, load, mistakes, type Kind } from "./helpers/wycheproof.ts";

const skip = FOLDER ? false : "WYCHEPROOF is not set";
const src = (file: string) => new URL(`../src/${file}`, import.meta.url).href;
const from = {
  core: src("core.ts"), ageKeys: src("age-keys.ts"), mlkem: src("mlkem.ts"), chacha: "@noble/ciphers/chacha.js",
  hkdf: "@noble/hashes/hkdf.js", hmac: "@noble/hashes/hmac.js", sha2: "@noble/hashes/sha2.js",
};

for (const kind of ["jws", "x25519", "aes-gcm", "chacha20-poly1305", "hkdf", "hmac", "ml-kem"] satisfies Kind[]) {
  test(`Wycheproof: ${kind}`, { skip }, async (t) => {
    const all = cases().filter((c) => c.kind === kind);
    const accepted = all.filter((c) => c.want === "ok").length;
    assert.ok(accepted > 0 && accepted < all.length, "there must be something to accept and something to refuse");
    assert.deepEqual(mistakes(all, await answers({ cases: all, from })), []);
    t.diagnostic(`${all.length} cases, ${accepted} to accept`);
  });
}

test("Wycheproof: every listed difference exists, and the two mislabelled tokens really are the valid one", { skip }, () => {
  const ids = new Set(cases().map((c) => c.id));
  assert.deepEqual(Object.keys(DIFFERENT).filter((id) => !ids.has(id)), []);
  const token = (id: number) => load("json_web_signature").flatMap((g) => g.tests).find((t) => t.tcId === id)!["jws"];
  assert.equal(token(367), token(357));
  assert.equal(token(370), token(357));
});
