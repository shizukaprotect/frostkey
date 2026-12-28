import { test } from "node:test";
import assert from "node:assert/strict";
import { MAX_PARTS, MAX_SECRET, combineParts, splitSecret, times } from "../src/shares.ts";
import { bech32, unbech32 } from "../src/age-keys.ts";

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const KEY = "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX";
function opened(parts: string[], joint = "\n"): string {
  const r = combineParts(parts.join(joint));
  assert.ok("secret" in r, JSON.stringify(r));
  return new TextDecoder().decode(r.secret);
}
function* subsets<T>(items: T[], size: number): Generator<T[]> {
  if (size === 0) { yield []; return; }
  for (let i = 0; i <= items.length - size; i++) for (const rest of subsets(items.slice(i + 1), size - 1)) yield [items[i]!, ...rest];
}

test("GF(2^8): the examples of FIPS 197 section 4.2, and every element against long multiplication", () => {
  assert.equal(times(0x57, 0x83), 0xc1);
  assert.equal(times(0x57, 0x13), 0xfe);
  for (let a = 0; a < 256; a++) for (let b = 0; b < 256; b++) {
    let wide = 0;
    for (let i = 0; i < 8; i++) if ((b >> i) & 1) wide ^= a << i;
    for (let i = 14; i >= 8; i--) if ((wide >> i) & 1) wide ^= 0x11b << (i - 8);
    if (times(a, b) !== wide) assert.fail(`${a} * ${b}`);
  }
});

test("any 3 of 5 parts open the key, in any order; fewer never do", () => {
  const parts = splitSecret(utf8(KEY), 3, 5);
  assert.equal(new Set(parts).size, 5);
  let n = 0;
  for (const some of subsets(parts, 3)) { assert.equal(opened(some), KEY); assert.equal(opened(some.reverse()), KEY); n++; }
  assert.equal(n, 10);
  assert.equal(opened(parts), KEY);
  for (const some of subsets(parts, 2)) assert.deepEqual(combineParts(some.join("\n")), { have: 2, needed: 3 });
  assert.deepEqual(combineParts([parts[0], parts[0], parts[0]].join("\n")), { have: 1, needed: 3 }, "the same part twice counts once");
});

test("every number of parts works", () => {
  for (let total = 2; total <= MAX_PARTS; total++) for (let needed = 2; needed <= total; needed++) {
    const parts = splitSecret(utf8("şifre"), needed, total);
    assert.equal(opened(parts.slice(-needed)), "şifre");
    if (needed > 2) assert.deepEqual(combineParts(parts.slice(1, needed).join(" ")), { have: needed - 1, needed });
  }
});

test("parts survive notes, wrapped lines and capitals", () => {
  const parts = splitSecret(utf8(KEY), 2, 3);
  const printed = parts.map((p, i) => `# FrostKey part ${i + 1}\r\n${p.toUpperCase().replace(/(.{40})/g, "$1\r\n  ")}\r\n`);
  assert.equal(opened(printed.slice(1), "\n\n"), KEY);
  assert.equal(opened(parts.slice(0, 2), ""), KEY);
});

test("limits", () => {
  const long = "a".repeat(MAX_SECRET);
  assert.equal(opened(splitSecret(utf8(long), 2, 2)), long);
  assert.throws(() => splitSecret(utf8(`${long}a`), 2, 2), /too long/);
  assert.throws(() => splitSecret(new Uint8Array(), 2, 2), /nothing to split/);
  for (const [needed, total] of [[1, 3], [4, 3], [2, 17], [2.5, 3], [0, 0]] as const) assert.throws(() => splitSecret(utf8("x"), needed, total), RangeError);
  assert.throws(() => combineParts(" \n# only a note\n"), /no parts/);
});

test("a changed letter is a typing mistake; a changed part with a new checksum is noticed too", () => {
  const parts = splitSecret(utf8(KEY), 2, 3);
  const [a, b] = parts as [string, string, string];
  for (let i = 0; i < a.length; i++) {
    const other = a[i] === "q" ? "p" : "q";
    assert.throws(() => combineParts(`${a.slice(0, i)}${other}${a.slice(i + 1)}\n${b}`), /typing mistake/, `letter ${i}`);
  }
  const { prefix, data } = unbech32(a)!;
  for (let i = 0; i < data.length; i++) for (const flip of [1, 0x80]) {
    const forged = data.slice();
    forged[i]! ^= flip;
    let r: ReturnType<typeof combineParts> | null = null;
    try { r = combineParts(`${bech32(prefix, forged)}\n${b}`); } catch (e) { assert.match((e as Error).message, /altered|different secrets|typing mistake|newer/); }
    assert.ok(!r || !("secret" in r), `byte ${i} accepted`);
  }
  assert.throws(() => combineParts(`${a}\n${splitSecret(utf8(KEY), 2, 3)[1]}`), /different secrets/);
  assert.throws(() => combineParts("age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"), /not a FrostKey part/);
});

test("a single part gives nothing away: its bytes are evenly spread, whatever the key", () => {
  // with 2 needed, part 1 is key + random; over many splits every value turns up about equally often
  const seen = new Uint32Array(256);
  for (let i = 0; i < 2000; i++) for (const v of unbech32(splitSecret(utf8("x"), 2, 2)[0]!)!.data.subarray(3, 35)) seen[v]!++;
  for (const n of seen) assert.ok(n > 170 && n < 340, `${n} instead of about 250`);
});
