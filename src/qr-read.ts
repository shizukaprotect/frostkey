// Reads QR codes from the pixels of a photo, a screenshot or a camera, after ISO/IEC 18004.
//
//   1. every pixel becomes dark or light, by comparing it with its surroundings
//   2. the three large squares are found by their runs of 1:1:3:1:1, and the small square opposite them
//   3. the grid of modules is laid over the picture through these four points (a perspective view)
//   4. the bytes are read, repaired (Reed-Solomon) and turned into text
import { alignment, blocks, capacity, correctionBytes, EXP, frame, LOG, MASKS, places, SHORT, times, withCheck, type Level, type Modules } from "./qr.ts";

export interface Pixels { width: number; height: number; data: Uint8ClampedArray | Uint8Array }
interface Point { x: number; y: number }

// ---------- repairing: Reed-Solomon ----------
/** Repairs a block in place. False when it has more wrong bytes than `most`. */
export function repair(block: Uint8Array, extra: number, most = extra >> 1): boolean {
  const n = block.length;
  const at = (poly: ArrayLike<number>, x: number): number => { let v = 0; for (let i = poly.length - 1; i >= 0; i--) v = times(v, x) ^ poly[i]!; return v; };
  const syndromes = (): number[] => Array.from({ length: extra }, (_, i) => { let v = 0; for (const b of block) v = times(v, EXP[i]!) ^ b; return v; });
  const s = syndromes();
  if (s.every((v) => v === 0)) return true;
  // Berlekamp and Massey: the shortest polynomial whose roots are the places of the errors
  let locator = [1], before = [1], errors = 0, gap = 1, last = 1;
  for (let k = 0; k < extra; k++) {
    let d = s[k]!;
    for (let i = 1; i <= errors; i++) d ^= times(locator[i] ?? 0, s[k - i]!);
    if (d === 0) { gap++; continue; }
    const factor = times(d, EXP[255 - LOG[last]!]!), next = locator.slice();
    before.forEach((c, i) => { next[i + gap] = (next[i + gap] ?? 0) ^ times(factor, c); });
    for (let i = 0; i < next.length; i++) next[i] ??= 0;
    if (2 * errors <= k) { before = locator; errors = k + 1 - errors; last = d; gap = 1; } else gap++;
    locator = next;
  }
  if (errors > most) return false;
  const value = Array.from({ length: errors }, (_, i) => { let v = 0; for (let j = 0; j <= i; j++) v ^= times(s[i - j]!, locator[j] ?? 0); return v; });
  const slope = locator.map((c, i) => (i % 2 ? c : 0)).slice(1); // the derivative: only odd powers stay
  let fixed = 0;
  for (let place = 0; place < n; place++) {
    const inverse = EXP[(255 - (n - 1 - place)) % 255]!; // 1 / 2^(power of this byte)
    if (at(locator, inverse) !== 0) continue;
    const below = at(slope, inverse);
    if (!below) return false;
    const top = times(at(value, inverse), EXP[(n - 1 - place) % 255]!);
    block[place]! ^= times(top, EXP[255 - LOG[below]!]!);
    fixed++;
  }
  return fixed === errors && syndromes().every((v) => v === 0);
}

// ---------- modules to text ----------
const FORMATS = Array.from({ length: 32 }, (_, i) => withCheck(i, 0x537, 10) ^ 0x5412);
const ones = (n: number): number => { let c = 0; for (; n; n &= n - 1) c++; return c; };
const LEVEL_OF: Level[] = ["M", "L", "H", "Q"];

function bytesToText(data: Uint8Array, version: number): string {
  let at = 0, out = "", label: string | null = null;
  const left = (): number => data.length * 8 - at;
  const take = (n: number): number => {
    if (n > left()) throw new RangeError("cut off");
    let v = 0;
    for (let i = 0; i < n; i++, at++) v = v * 2 + ((data[at >> 3]! >> (7 - (at & 7))) & 1);
    return v;
  };
  const wide = version < 10 ? 0 : version < 27 ? 1 : 2;
  while (left() >= 4) {
    const mode = take(4);
    if (mode === 0) break;
    if (mode === 1) { // digits, three in ten bits
      let n = take([10, 12, 14][wide]!);
      for (; n >= 3; n -= 3) out += String(take(10)).padStart(3, "0");
      if (n) out += String(take(n === 2 ? 7 : 4)).padStart(n, "0");
    } else if (mode === 2) { // capitals and digits, two in eleven bits
      let n = take([9, 11, 13][wide]!);
      for (; n >= 2; n -= 2) { const v = take(11); out += (SHORT[Math.floor(v / 45)] ?? "") + SHORT[v % 45]!; }
      if (n) out += SHORT[take(6)] ?? "";
    } else if (mode === 4) {
      const n = take(wide ? 16 : 8), bytes = Uint8Array.from({ length: n }, () => take(8));
      if (label) out += new TextDecoder(label).decode(bytes);
      else try { out += new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); } catch { out += new TextDecoder("iso-8859-1").decode(bytes); }
    } else if (mode === 8) { // Kanji: Shift JIS in thirteen bits
      const n = take([8, 10, 12][wide]!), bytes = new Uint8Array(n * 2);
      for (let i = 0; i < n; i++) {
        const v = take(13), pair = Math.floor(v / 0xc0) * 256 + (v % 0xc0), code = pair + (pair < 0x1f00 ? 0x8140 : 0xc140);
        bytes[2 * i] = code >> 8;
        bytes[2 * i + 1] = code & 255;
      }
      out += new TextDecoder("shift_jis").decode(bytes);
    } else if (mode === 7) { // says how the bytes that follow are encoded
      const first = take(8), id = first < 128 ? first : first < 192 ? (first & 63) * 256 + take(8) : (first & 31) * 65_536 + take(16);
      label = id === 26 ? "utf-8" : id === 20 ? "shift_jis" : id === 25 ? "utf-16be" : id === 29 ? "gb18030" : id === 28 ? "big5" : id === 30 ? "euc-kr"
        : id >= 21 && id <= 24 ? `windows-125${[0, 1, 2, 6][id - 21]}` : id >= 3 && id <= 18 && id !== 14 ? `iso-8859-${id - 2}` : null;
    } else if (mode === 3) take(16); // one of several codes that belong together
    else if (mode === 9) take(8);
    else if (mode !== 5) throw new RangeError("unknown mode");
  }
  return out;
}

/** The text of a grid of modules, or null. */
export function readModules(grid: Modules): string | null {
  const size = grid.length, version = (size - 17) / 4;
  let near = 4, format = -1;
  for (const second of [false, true]) {
    let seen = 0;
    for (let i = 0; i < 15; i++) {
      const dark = second
        ? (i < 8 ? grid[8]![size - 1 - i] : grid[size - 15 + i]![8])
        : i < 6 ? grid[i]![8] : i < 8 ? grid[i + 1]![8] : grid[8]![i === 8 ? 7 : 14 - i];
      if (dark) seen |= 1 << i;
    }
    FORMATS.forEach((f, id) => { const d = ones(f ^ seen); if (d < near) { near = d; format = id; } });
  }
  if (format < 0) return null;
  const level = LEVEL_OF[format >> 3]!, mask = MASKS[format & 7]!;
  const whole = capacity(version), all = new Uint8Array(whole);
  places(frame(version)).forEach(([x, y], i) => { if (i < whole * 8 && grid[y]![x] !== mask(x, y)) all[i >> 3]! |= 128 >> (i & 7); });
  // the blocks were written one byte of each in turn
  const count = blocks(version, level), extra = correctionBytes(version, level), room = whole - count * extra;
  const shorter = count - (room % count), length = Math.floor(room / count);
  const parts = Array.from({ length: count }, (_, i) => new Uint8Array(length + (i < shorter ? 0 : 1) + extra));
  let at = 0;
  for (let i = 0; i <= length; i++) for (const p of parts) if (i < p.length - extra) p[i] = all[at++]!;
  for (let i = 0; i < extra; i++) for (const p of parts) p[p.length - extra + i] = all[at++]!;
  // the smallest codes keep a few of these bytes to notice wrong repairs (table 9 of the standard)
  const spare = ({ "1L": 3, "1M": 2, "1Q": 1, "1H": 1, "2L": 2, "3L": 1 } as Record<string, number>)[`${version}${level}`] ?? 0;
  if (!parts.every((p) => repair(p, extra, (extra - spare) >> 1))) return null;
  const data = new Uint8Array(room);
  at = 0;
  for (const p of parts) { data.set(p.subarray(0, p.length - extra), at); at += p.length - extra; }
  try { return bytesToText(data, version) || null; } catch { return null; }
}

// ---------- pixels to dark and light ----------
interface Bits { w: number; h: number; dark: Uint8Array }
function toGrey({ width: w, height: h, data }: Pixels, most: number): { w: number; h: number; grey: Uint8Array } {
  const step = Math.max(1, Math.max(w, h) / most), nw = Math.floor(w / step), nh = Math.floor(h / step), grey = new Uint8Array(nw * nh);
  for (let y = 0; y < nh; y++) for (let x = 0; x < nw; x++) {
    const x1 = Math.floor(x * step), x2 = Math.max(x1 + 1, Math.floor((x + 1) * step)), y1 = Math.floor(y * step), y2 = Math.max(y1 + 1, Math.floor((y + 1) * step));
    let sum = 0;
    for (let v = y1; v < y2; v++) for (let u = x1; u < x2; u++) {
      const i = 4 * (v * w + u), a = data[i + 3]!; // transparent counts as white
      sum += ((data[i]! * 77 + data[i + 1]! * 150 + data[i + 2]! * 29) * a) / 65_280 + 255 - a;
    }
    grey[y * nw + x] = sum / ((x2 - x1) * (y2 - y1));
  }
  return { w: nw, h: nh, grey };
}
/** One limit for the whole picture: the one that separates two groups best (Otsu). */
function byOneLimit({ w, h, grey }: { w: number; h: number; grey: Uint8Array }): Bits {
  const counts = new Uint32Array(256);
  let sum = 0;
  for (const g of grey) { counts[g]!++; sum += g; }
  let below = 0, sumBelow = 0, best = -1, limit = 127;
  for (let i = 0; i < 256; i++) {
    below += counts[i]!;
    sumBelow += i * counts[i]!;
    const above = grey.length - below;
    if (!below || !above) continue;
    const spread = below * above * (sumBelow / below - (sum - sumBelow) / above) ** 2;
    if (spread > best) { best = spread; limit = i; }
  }
  return { w, h, dark: grey.map((g) => (g <= limit ? 1 : 0)) };
}
/** A limit for each pixel: the mean of a square around it. Works with shadows. */
function bySurroundings({ w, h, grey }: { w: number; h: number; grey: Uint8Array }, part: number): Bits {
  const sums = new Float64Array((w + 1) * (h + 1)), dark = new Uint8Array(w * h), r = Math.max(4, Math.round(Math.max(w, h) / part / 2));
  for (let y = 0; y < h; y++) for (let x = 0, row = 0; x < w; x++) {
    row += grey[y * w + x]!;
    sums[(y + 1) * (w + 1) + x + 1] = sums[y * (w + 1) + x + 1]! + row;
  }
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const x1 = Math.max(0, x - r), x2 = Math.min(w, x + r + 1), y1 = Math.max(0, y - r), y2 = Math.min(h, y + r + 1);
    const sum = sums[y2 * (w + 1) + x2]! - sums[y1 * (w + 1) + x2]! - sums[y2 * (w + 1) + x1]! + sums[y1 * (w + 1) + x1]!;
    if (grey[y * w + x]! * (x2 - x1) * (y2 - y1) < sum * 0.94) dark[y * w + x] = 1;
  }
  return { w, h, dark };
}

// ---------- finding the squares ----------
const isDark = (b: Bits, x: number, y: number): boolean => {
  const u = Math.floor(x), v = Math.floor(y);
  return u >= 0 && v >= 0 && u < b.w && v < b.h && b.dark[v * b.w + u] === 1;
};
const inside = (b: Bits, x: number, y: number): boolean => x >= 0 && y >= 0 && x < b.w && y < b.h;
/** Are these five runs about 1:1:3:1:1? */
function fits(runs: number[]): boolean {
  const unit = runs.reduce((a, r) => a + r, 0) / 7;
  return unit >= 0.9 && runs.every((r, i) => (i === 2 ? Math.abs(r - 3 * unit) < 1.6 * unit : Math.abs(r - unit) < 0.75 * unit + 0.3));
}
/** Goes both ways from a dark centre and measures the five runs; gives the middle back if they fit. */
function across(b: Bits, cx: number, cy: number, dx: number, dy: number, limit: number): { shift: number; length: number } | null {
  const runs = [0, 0, 0, 0, 0], ends = [0, 0];
  for (const side of [0, 1]) {
    const sign = side ? 1 : -1;
    let k = side ? 1 : 0;
    for (let ring = 0; ring < 3; ring++) {
      const from = k;
      while (isDark(b, cx + sign * k * dx, cy + sign * k * dy) === (ring !== 1) && inside(b, cx + sign * k * dx, cy + sign * k * dy)) if (++k > limit) return null;
      runs[2 + sign * ring]! += k - from;
      if (ring === 0) ends[side] = k;
      if (!inside(b, cx + sign * k * dx, cy + sign * k * dy) && ring < 2) return null;
    }
  }
  return fits(runs) ? { shift: (ends[1]! - ends[0]!) / 2, length: runs.reduce((a, r) => a + r, 0) } : null;
}
interface Corner extends Point { unit: number; seen: number }
function corners(b: Bits): Corner[] {
  const found: Corner[] = [], step = Math.max(1, Math.floor(b.h / 500));
  for (let y = 0; y < b.h; y += step) {
    const runs: number[] = [];
    let from = 0, dark = false;
    for (let x = 0; x <= b.w; x++) {
      const here = x < b.w && b.dark[y * b.w + x] === 1;
      if (here === dark && x < b.w) continue;
      runs.push(x - from);
      from = x;
      if (dark && runs.length >= 5) {
        const five = runs.slice(-5);
        if (fits(five)) {
          const length = five.reduce((a, r) => a + r, 0), limit = 2.5 * length;
          let cx = x - five[4]! - five[3]! - five[2]! / 2, cy = y + 0.5;
          const down = across(b, cx, cy, 0, 1, limit);
          if (down) {
            cy += down.shift;
            const side = across(b, cx, cy, 1, 0, limit);
            if (side) {
              cx += side.shift;
              const unit = (side.length + down.length) / 14;
              const near = found.find((f) => Math.hypot(f.x - cx, f.y - cy) < 2 * f.unit && Math.max(f.unit, unit) < 1.6 * Math.min(f.unit, unit));
              if (near) {
                const n = near.seen + 1;
                near.x += (cx - near.x) / n; near.y += (cy - near.y) / n; near.unit += (unit - near.unit) / n; near.seen = n;
              } else found.push({ x: cx, y: cy, unit, seen: 1 });
            }
          }
        }
      }
      dark = !dark;
    }
  }
  return found.sort((a, c) => c.seen - a.seen).slice(0, 14);
}

// ---------- laying the grid ----------
type Map8 = [number, number, number, number, number, number, number, number];
/** The perspective view that takes the four points `from` to `to`. */
function view(from: Point[], to: Point[]): Map8 | null {
  const rows = from.flatMap(({ x, y }, i) => {
    const { x: u, y: v } = to[i]!;
    return [[x, y, 1, 0, 0, 0, -u * x, -u * y, u], [0, 0, 0, x, y, 1, -v * x, -v * y, v]];
  });
  for (let c = 0; c < 8; c++) {
    let best = c;
    for (let r = c + 1; r < 8; r++) if (Math.abs(rows[r]![c]!) > Math.abs(rows[best]![c]!)) best = r;
    if (Math.abs(rows[best]![c]!) < 1e-9) return null;
    [rows[c], rows[best]] = [rows[best]!, rows[c]!];
    for (let r = 0; r < 8; r++) {
      if (r === c) continue;
      const f = rows[r]![c]! / rows[c]![c]!;
      for (let k = c; k < 9; k++) rows[r]![k]! -= f * rows[c]![k]!;
    }
  }
  return rows.map((r, i) => r[8]! / r[i]!) as Map8;
}
const through = (m: Map8, x: number, y: number): Point => {
  const w = m[6] * x + m[7] * y + 1;
  return { x: (m[0] * x + m[1] * y + m[2]) / w, y: (m[3] * x + m[4] * y + m[5]) / w };
};

/** Length of seven modules at a corner, measured along the line to another corner. */
function sevenModules(b: Bits, a: Point, to: Point): number | null {
  const d = Math.hypot(to.x - a.x, to.y - a.y), r = across(b, a.x, a.y, (to.x - a.x) / d / 4, (to.y - a.y) / d / 4, 2 * d);
  return r ? r.length / 4 : null;
}
/** The small square nearest to where it should be: `right` and `down` are one module in the picture. */
function smallSquare(b: Bits, at: Point, right: Point, down: Point, reach: number): Point | null {
  const unit = Math.hypot(right.x, right.y), step = Math.max(0.5, unit / 4), n = Math.ceil((reach * unit) / step);
  let best = 20.5, sum = { x: 0, y: 0 }, count = 0, away = Infinity;
  for (let j = -n; j <= n; j++) for (let i = -n; i <= n; i++) {
    const cx = at.x + i * step, cy = at.y + j * step;
    if (!isDark(b, cx, cy)) continue;
    let score = 0;
    for (let v = -2; v <= 2; v++) for (let u = -2; u <= 2; u++) {
      const want = Math.max(Math.abs(u), Math.abs(v)) !== 1;
      if (isDark(b, cx + u * right.x + v * down.x, cy + u * right.y + v * down.y) === want) score++;
    }
    const far = Math.hypot(i, j) * step;
    if (score > best || (score === best && far < away - 2 * unit)) { best = score; sum = { x: cx, y: cy }; count = 1; away = far; }
    else if (score === best && Math.hypot(cx - sum.x / count, cy - sum.y / count) < unit) { sum.x += cx; sum.y += cy; count++; }
  }
  return count ? { x: sum.x / count, y: sum.y / count } : null;
}
function sample(b: Bits, m: Map8, size: number): Modules {
  return Array.from({ length: size }, (_, y) => Array.from({ length: size }, (_, x) => {
    let dark = 0;
    for (const [u, v] of [[0.5, 0.5], [0.3, 0.5], [0.7, 0.5], [0.5, 0.3], [0.5, 0.7]] as const) { const p = through(m, x + u, y + v); if (isDark(b, p.x, p.y)) dark++; }
    return dark > 2;
  }));
}
const mirrored = (g: Modules): Modules => g.map((_, y) => g.map((row) => row[y]!));

function readTriple(b: Bits, top: Point, a: Point, c: Point): string | null {
  // seen from the front, going from the right corner to the lower one turns clockwise
  const [right, low] = (a.x - top.x) * (c.y - top.y) - (a.y - top.y) * (c.x - top.x) > 0 ? [a, c] : [c, a];
  const lengths = [sevenModules(b, top, right), sevenModules(b, right, top), sevenModules(b, top, low), sevenModules(b, low, top)];
  const pairs = [[right, 0], [low, 2]] as const, guesses: number[] = [];
  for (const [p, i] of pairs) {
    const l = [lengths[i], lengths[i + 1]].filter((x) => x !== null && x !== undefined);
    if (l.length) guesses.push(Math.hypot(p.x - top.x, p.y - top.y) / (l.reduce((s, x) => s + x, 0) / l.length / 7) + 7);
  }
  if (!guesses.length) return null;
  const guess = (guesses.reduce((s, x) => s + x, 0) / guesses.length - 17) / 4, reach = guess > 6 ? 3 : 1;
  const versions = Array.from({ length: 2 * reach + 1 }, (_, i) => Math.round(guess) - reach + i).filter((v) => v >= 1 && v <= 40 && Math.abs(v - guess) < reach + 0.2)
    .sort((x, y) => Math.abs(x - guess) - Math.abs(y - guess));
  for (const version of versions) {
    const size = 4 * version + 17, far = size - 3.5, span = size - 7;
    const e = { x: (right.x - top.x) / span, y: (right.y - top.y) / span }, d = { x: (low.x - top.x) / span, y: (low.y - top.y) / span };
    const flat = { x: right.x + low.x - top.x, y: right.y + low.y - top.y };
    const views: (Map8 | null)[] = [];
    const three = [{ x: 3.5, y: 3.5 }, { x: far, y: 3.5 }, { x: 3.5, y: far }], seen = [top, right, low];
    if (version > 1) {
      const mark = alignment(version).at(-1)! + 0.5, k = mark - 3.5;
      const expected = { x: top.x + k * (e.x + d.x), y: top.y + k * (e.y + d.y) };
      for (const r of [3, 3 + size / 9]) {
        const p = smallSquare(b, expected, e, d, r);
        if (p) views.push(view([...three, { x: mark, y: mark }], [...seen, p]));
      }
    }
    const fourth = { x: far, y: far };
    views.push(view([...three, fourth], [...seen, flat]));
    // without a small square, the fourth point of a tilted code has to be tried out
    if (version < 3 && views.length === 1) {
      for (let v = -5; v <= 5; v++) for (let u = -5; u <= 5; u++) {
        const p = { x: flat.x + 0.6 * (u * e.x + v * d.x), y: flat.y + 0.6 * (u * e.y + v * d.y) };
        if (u || v) views.push(view([...three, fourth], [...seen, p]));
      }
    }
    for (const m of views) {
      if (!m) continue;
      const grid = sample(b, m, size), text = readModules(grid) ?? readModules(mirrored(grid));
      if (text !== null) return text;
    }
  }
  return null;
}
function readBits(b: Bits): string | null {
  const c = corners(b), tries: { cost: number; points: [Point, Point, Point] }[] = [];
  for (let i = 0; i < c.length; i++) for (let j = i + 1; j < c.length; j++) for (let k = j + 1; k < c.length; k++) {
    const p = [c[i]!, c[j]!, c[k]!], units = p.map((q) => q.unit), uneven = Math.max(...units) / Math.min(...units);
    if (uneven > 2.2) continue;
    for (let t = 0; t < 3; t++) {
      const top = p[t]!, a = p[(t + 1) % 3]!, d = p[(t + 2) % 3]!;
      const la = Math.hypot(a.x - top.x, a.y - top.y), ld = Math.hypot(d.x - top.x, d.y - top.y);
      if (Math.min(la, ld) < 10 * Math.min(...units)) continue;
      const cos = Math.abs(((a.x - top.x) * (d.x - top.x) + (a.y - top.y) * (d.y - top.y)) / (la * ld));
      if (cos > 0.6) continue;
      tries.push({ cost: cos + Math.abs(Math.log(la / ld)) + 0.5 * (uneven - 1) - 0.02 * Math.min(10, top.seen, a.seen, d.seen), points: [top, a, d] });
    }
  }
  for (const { points } of tries.sort((x, y) => x.cost - y.cost).slice(0, 12)) {
    const text = readTriple(b, ...points);
    if (text !== null) return text;
  }
  return null;
}

/** The text of a QR code in the picture, or null. `thorough` looks longer: for a single photo, not for a camera. */
export function readQr(pixels: Pixels, thorough = true): string | null {
  const sizes = thorough ? [800, 1600, 400] : [640];
  for (const size of sizes) {
    if (size !== sizes[0] && size > 1.2 * Math.max(pixels.width, pixels.height)) continue;
    const grey = toGrey(pixels, size);
    for (const make of [() => bySurroundings(grey, 5), () => byOneLimit(grey), ...(thorough ? [() => bySurroundings(grey, 14)] : [])]) {
      const b = make(), text = readBits(b);
      if (text !== null) return text;
      if (!thorough) continue;
      const light = readBits({ ...b, dark: b.dark.map((x) => 1 - x) }); // a light code on a dark ground
      if (light !== null) return light;
    }
  }
  return null;
}
