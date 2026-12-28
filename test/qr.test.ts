import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { qrCode, qrPath, wifiText, type Level } from "../src/qr.ts";

const print = (text: string, level: Level): string => {
  const code = qrCode(text, level);
  assert.equal(code.size, 4 * code.version + 17);
  return `${code.version} ${createHash("sha256").update(code.modules.map((r) => r.map(Number).join("")).join("")).digest("hex").slice(0, 16)}`;
};

test("codes that an independent reader (OpenCV) has read back stay as they are", () => {
  const known: [string, Level, string][] = [
    ["FROSTKEY-PART-1QYPSRUK29", "M", "2 2aa116daacd6d59c"],
    ["https://shizukaprotect.github.io/frostkey/", "L", "3 2f9e7c7564e3f628"],
    ["şğü 日本 ❄", "Q", "2 4636fcbcce87e7d3"],
    ["a", "H", "1 bb4ebea10d02c0ed"],
    ["a".repeat(500), "M", "17 c61a9990a414d2ae"],
    ["A".repeat(4296), "L", "40 cc135592b2a99eeb"],
    ["a".repeat(1273), "H", "40 e1c86db49fe76371"],
  ];
  for (const [text, level, expected] of known) assert.equal(print(text, level), expected);
});

test("capacity: the largest texts of the standard fit, one more letter does not", () => {
  const most: [Level, bytes: number, capitals: number][] = [["L", 2953, 4296], ["M", 2331, 3391], ["Q", 1663, 2420], ["H", 1273, 1852]];
  for (const [level, bytes, capitals] of most) {
    for (const [letter, n] of [["a", bytes], ["A", capitals]] as const) {
      assert.equal(qrCode(letter.repeat(n), level).version, 40);
      assert.throws(() => qrCode(letter.repeat(n + 1), level), /too long/);
    }
  }
  assert.equal(qrCode("a".repeat(14), "M").version, 1);
  assert.equal(qrCode("a".repeat(15), "M").version, 2);
  assert.throws(() => qrCode(""), /nothing/);
});

test("the path draws exactly the dark modules", () => {
  const code = qrCode("frostkey");
  const seen = code.modules.map((row) => row.map(() => false));
  for (const [, x, y, w] of qrPath(code).matchAll(/M(\d+) (\d+)h(\d+)v1H\d+z/g)) for (let i = 0; i < Number(w); i++) seen[Number(y)]![Number(x) + i] = true;
  assert.deepEqual(seen, code.modules);
});

test("Wi-Fi names and passwords are escaped", () => {
  assert.equal(wifiText("Ev;1", 'a"b\\c:d,e'), 'WIFI:T:WPA;S:Ev\\;1;P:a\\"b\\\\c\\:d\\,e;;');
  assert.equal(wifiText("Kafe", "", true), "WIFI:T:nopass;S:Kafe;H:true;;");
});
