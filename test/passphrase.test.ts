import { test } from "node:test";
import assert from "node:assert/strict";
import { parseWordlist, generatePassphrase, passphraseEntropy, MIN_WORDS_IN_LIST } from "../src/passphrase.ts";
import en from "../src/wordlists/en.ts";
import tr from "../src/wordlists/tr.ts";

test("built-in lists are large, unique and clean", () => {
  for (const [name, list] of [["en", en], ["tr", tr]] as const) {
    assert.ok(list.length >= 2048, `${name} has ${list.length} words`);
    assert.equal(new Set(list).size, list.length, `${name} has duplicates`);
    for (const w of list) assert.match(w, /^\p{Ll}{3,12}$/u, `${name}: ${w}`);
  }
  assert.ok(tr.includes("yıldız") && tr.includes("şelale"));
});

test("passphrases have the requested shape and entropy", () => {
  const r = generatePassphrase({ words: tr, count: 6, separator: "-", locale: "tr" });
  const parts = r.phrase.split("-");
  assert.equal(parts.length, 6);
  for (const p of parts) assert.ok(tr.includes(p), p);
  assert.equal(r.entropy, passphraseEntropy(tr.length, 6));
  assert.ok(r.entropy > 66);
});

test("capitalisation is locale aware and numbers are added once", () => {
  const words = Array.from({ length: 64 }, () => "istanbul");
  const r = generatePassphrase({ words: [...new Set(words), ...en.slice(0, 63)], count: 12, separator: " ", capitalize: true, addNumber: true, locale: "tr" });
  assert.equal((r.phrase.match(/\d+/g) ?? []).length, 1);
  for (const w of r.phrase.split(" ")) assert.match(w, /^\p{Lu}/u);
  const cap = generatePassphrase({ words: ["istanbul", ...en.slice(0, 70)], count: 12, capitalize: true, locale: "tr" });
  assert.ok(!cap.phrase.includes("Istanbul")); // Turkish dotted capital İ
});

test("parseWordlist handles lines, commas, diceware and duplicates", () => {
  const r = parseWordlist("11111 kar\n11112 Elma, elma;gemi  yıldız\n42 !!! a x".replace("x", "çok-uzun"));
  assert.deepEqual(r.words, ["kar", "elma", "gemi", "yıldız", "çok-uzun"]);
  assert.equal(r.duplicates, 1);
  assert.equal(r.skipped, 2); // "!!!" and the single letter "a"
});

test("small or empty lists and bad counts are refused", () => {
  assert.throws(() => generatePassphrase({ words: ["a", "b"], count: 6 }), new RegExp(String(MIN_WORDS_IN_LIST)));
  assert.throws(() => generatePassphrase({ words: en, count: 2 }), /between 3 and 12/);
});

test("hand-picked words always appear, in shuffled positions, and add no entropy", () => {
  const include = ["shizuka", "frostkey"];
  const seenFirst = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const r = generatePassphrase({ words: en, count: 5, include });
    const parts = r.phrase.split("-");
    assert.equal(parts.length, 5);
    for (const w of include) assert.ok(parts.includes(w), r.phrase);
    seenFirst.add(parts[0]!);
    assert.equal(r.entropy, passphraseEntropy(en.length, 5, false, 2));
  }
  assert.ok(seenFirst.has("shizuka") && seenFirst.has("frostkey"), "picked words should move around");
  assert.equal(generatePassphrase({ words: en, count: 3, include: ["a1", "b2", "c3"] }).entropy, 0);
  assert.throws(() => generatePassphrase({ words: en, count: 3, include: ["a", "b", "c", "d"] }), /picked 4 words/);
});

test("English list is the EFF Large Wordlist minus its 4 hyphenated words, unchanged", async () => {
  const { createHash } = await import("node:crypto");
  assert.equal(en.length, 7772);
  assert.equal(en[0], "abacus");
  assert.equal(en.at(-1), "zoom");
  // SHA-256 of the words joined by newlines, from EFF's list (checked in two independent copies)
  assert.equal(createHash("sha256").update(en.join("\n")).digest("hex"), "76e3348ad957cad7d9c5c68873e89410ed998c19f4956367ab52d9aec4eee884");
});

test("Turkish list: Turkish letters only, and still unique when typed without them", () => {
  const fold = (w: string) => w.replace(/ç/g, "c").replace(/ğ/g, "g").replace(/ı/g, "i").replace(/ö/g, "o").replace(/ş/g, "s").replace(/ü/g, "u");
  for (const w of tr) assert.match(w, /^[abcçdefgğhıijklmnoöprsştuüvyz]+$/, w);
  const seen = new Map<string, string>();
  for (const w of tr) {
    const f = fold(w);
    assert.ok(!seen.has(f), `${seen.get(f)} / ${w} look the same without Turkish letters`);
    seen.set(f, w);
  }
});
