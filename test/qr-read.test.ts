import { test } from "node:test";
import assert from "node:assert/strict";
import { qrCode, readWifi, wifiText, type Level, type Modules } from "../src/qr.ts";
import { readModules, readQr, type Pixels } from "../src/qr-read.ts";

/** Draws a code as a photo would show it: turned, in perspective, with uneven light and noise. */
function photo(grid: Modules, angle: number, tilt: number, noise: number): Pixels {
  const w = 420, h = 420, n = grid.length, data = new Uint8ClampedArray(w * h * 4), c = Math.cos(angle), s = Math.sin(angle), scale = (n + 8) / 260;
  let seed = 7;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const u = x - w / 2, v = y - h / 2, d = 1 + (tilt * v) / h;
    const gx = Math.floor((((c * u + s * v) / d) * scale) + n / 2), gy = Math.floor((((c * v - s * u) / d) * scale) + n / 2);
    const paper = gx >= -4 && gy >= -4 && gx < n + 4 && gy < n + 4;
    seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
    const value = (paper ? (grid[gy]?.[gx] ? 40 : 210) : 130) * (0.55 + (0.45 * x) / w) + ((seed / 2_147_483_648) - 0.5) * noise;
    data.set([value, value, value, 255], 4 * (y * w + x));
  }
  return { width: w, height: h, data };
}
const TEXTS = ["https://shizukaprotect.github.io/frostkey/", "HELLO WORLD 123", "şğü 日本 ❄", "a".repeat(300)];

test("reads back what FrostKey writes, in every level and many versions", () => {
  for (const level of ["L", "M", "Q", "H"] as Level[]) for (const length of [1, 40, 120, 400, 1000]) {
    const text = "Aç1 ".repeat(length / 4 + 1).slice(0, length);
    assert.equal(readModules(qrCode(text, level).modules), text);
  }
});

test("finds the code turned, tilted, in shadow, mirrored and light on dark", () => {
  for (const text of TEXTS) {
    const grid = qrCode(text).modules;
    for (const [angle, tilt] of [[0, 0], [0.5, 0.15], [1.6, -0.2], [2.4, 0.1], [3.9, 0]] as const) assert.equal(readQr(photo(grid, angle, tilt, 24)), text, `${text.slice(0, 9)} ${angle}`);
    assert.equal(readQr(photo(grid.map((r) => r.slice().reverse()), 0.3, 0, 10)), text);
    const dark = photo(grid, 0, 0, 0);
    dark.data.forEach((v, i) => { if (i % 4 !== 3) dark.data[i] = 255 - v; });
    assert.equal(readQr(dark), text);
  }
});

test("damage is repaired up to a point, and never gives a wrong text", () => {
  const text = "damage test", clean = qrCode(text, "H").modules;
  let read = 0;
  for (let round = 0; round < 300; round++) {
    const grid = clean.map((r) => r.slice()), flips = round;
    for (let k = 0, at = round * 31 + 5; k < flips; k++, at = (at * 137 + 91) % 10_007) {
      const x = 9 + (at % (grid.length - 9)), y = 9 + (Math.floor(at / 13) % (grid.length - 9));
      grid[y]![x] = !grid[y]![x];
    }
    const got = readModules(grid);
    assert.ok(got === text || got === null, String(got));
    if (got) read++;
  }
  assert.ok(read > 15 && read < 300, String(read));
  const blank: Pixels = { width: 60, height: 60, data: new Uint8ClampedArray(60 * 60 * 4).fill(255) };
  assert.equal(readQr(blank), null);
  assert.equal(readQr({ width: 1, height: 1, data: new Uint8ClampedArray(4) }), null);
});

test("Wi-Fi texts are taken apart as they were put together", () => {
  for (const [name, password] of [["Ev;1", 'a"b\\c:d,e'], ["Kafe", ""], ["P:x;S:y", "S:1;"]] as const) assert.deepEqual(readWifi(wifiText(name, password)), { name, password });
  assert.equal(readWifi("https://example.com"), null);
});
