import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzePassword, generatePassword } from "../src/core.ts";
import { estimate } from "../src/strength.ts";
import en from "../src/wordlists/en.ts";
import tr from "../src/wordlists/tr.ts";

const dicts = [{ name: "en", words: new Set(en) }, { name: "tr", words: new Set(tr) }];
const a = (pw: string) => analyzePassword(pw, dicts);

test("name + word + year + symbol is no longer 'very strong'", () => {
  const r = a("Shizuka-Protect-2026!");
  assert.ok(r.score <= 2, `${r.label} ${r.entropy}`);
  assert.ok(r.entropy < 62);
  for (const code of ["words", "year", "pattern"] as const) assert.ok(r.codes.includes(code), code);
  assert.deepEqual(estimate("Shizuka-Protect-2026!", dicts).tokens.map((t) => t.kind),
    ["word", "separator", "word", "separator", "year", "separator"]);
});

test("common patterns are weak", () => {
  for (const pw of ["P@ssw0rd2024!", "Summer2025!", "Ahmet1990", "ilovemydog", "qwerty123456", "Galatasaray1905", "zxcvbnmasdfgh"]) {
    assert.ok(a(pw).score <= 1, `${pw}: ${a(pw).label} ${a(pw).entropy}`);
  }
});

test("random passwords and generated passphrases stay strong", () => {
  // a few random strings happen to look like a word; they may drop to "strong", never lower
  const scores = Array.from({ length: 300 }, () => a(generatePassword(20)).score);
  assert.ok(Math.min(...scores) >= 3);
  assert.ok(scores.filter((s) => s === 4).length >= 290, String(scores.filter((s) => s === 4).length));
  assert.ok(a("xK9#mQ2$vL7!pR4@").score >= 3);
  assert.ok(!a("xK9#mQ2$vL7!pR4@").codes.includes("words"), "random characters are not words");
  // 6 EFF words or 7 Turkish words: what the passphrase tab produces by default
  assert.ok(a("abacus-zoom-lid-thing-uncle-oval").score >= 3);
  assert.ok(a("kar-elma-gemi-yıldız-kapı-masa-deniz").score >= 3);
});

test("dictionary words count as words, l33t and capitals barely help", () => {
  const plain = estimate("battery", dicts).bits;
  const fancy = estimate("B4ttery", dicts).bits;
  assert.ok(fancy - plain <= 3, `${plain} -> ${fancy}`);
  assert.equal(estimate("battery", dicts).tokens[0]!.kind, "dictionary");
});

test("without word lists the estimate still catches names and years", () => {
  assert.ok(analyzePassword("Shizuka-Protect-2026!").score <= 2);
});

test("personal facts the user gives make a password built from them weak", async () => {
  const { personalDictionary } = await import("../src/core.ts");
  const me = personalDictionary("Shizuka, Pamuk 1998 Kadıköy");
  assert.ok(a("Pamuk1998!").score <= 2);
  const r = analyzePassword("Pamuk1998!", [me, ...dicts]);
  assert.equal(r.score, 0, `${r.label} ${r.entropy}`);
  assert.ok(r.codes.includes("personal"));
  assert.ok(analyzePassword("kadıköy-P4muk", [me, ...dicts]).codes.includes("personal"), "l33t and case are seen through");
  // unrelated passwords are not affected
  assert.equal(analyzePassword("xK9#mQ2$vL7!pR4@", [me, ...dicts]).score, a("xK9#mQ2$vL7!pR4@").score);
});
