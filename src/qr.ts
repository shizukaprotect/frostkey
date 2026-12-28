// QR codes after ISO/IEC 18004: versions 1 to 40, all four levels of error correction, and the two
// ways of writing that FrostKey needs: capital letters and digits (short), or any bytes (UTF-8).

export type Level = "L" | "M" | "Q" | "H";
/** Dark modules are true. */
export type Modules = boolean[][];
export interface QrCode { version: number; size: number; modules: Modules }

const LEVELS: Level[] = ["L", "M", "Q", "H"];
/** Table 9 of the standard, for versions 1 to 40: error correction bytes of a block, and the number of blocks. */
const CORRECTION: Record<Level, [bytes: number[], blocks: number[]]> = {
  L: [[7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28],
    [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25]],
  M: [[10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28],
    [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49]],
  Q: [[13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28],
    [1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68]],
  H: [[17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30],
    [1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81]],
};
/** From version 27 on, every block has the same number of correction bytes. */
export const correctionBytes = (version: number, level: Level): number => CORRECTION[level][0][version - 1] ?? (level === "M" ? 28 : 30);
export const blocks = (version: number, level: Level): number => CORRECTION[level][1][version - 1]!;

/** Where the small squares (alignment patterns) have their centres, on both axes. */
export function alignment(version: number): number[] {
  if (version === 1) return [];
  const last = 4 * version + 10, gaps = Math.floor(version / 7) + 1;
  const step = version === 32 ? 26 : 2 * Math.ceil((last - 6) / gaps / 2);
  return [6, ...Array.from({ length: gaps }, (_, i) => last - step * (gaps - 1 - i))];
}
/** Bytes, data and correction together, that a version holds. */
export function capacity(version: number): number {
  const size = 4 * version + 17, small = alignment(version).length;
  let modules = size * size - 3 * 64 - 31 - 2 * (size - 16); // corners with their borders, format, timing
  if (small) modules -= 25 * (small * small - 3) - 10 * (small - 2); // the ones on a timing line share 5 modules with it
  if (version >= 7) modules -= 36;
  return modules >> 3;
}

// ---------- error correction: Reed-Solomon over GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1 ----------
export const EXP = new Uint8Array(510), LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = EXP[i + 255] = x;
  LOG[x] = i;
  x = (x << 1) ^ (x > 127 ? 0x11d : 0);
}
export const times = (a: number, b: number): number => (a && b ? EXP[LOG[a]! + LOG[b]!]! : 0);

/** The remainder of data(x) * x^count divided by (x - 1)(x - 2)(x - 4)… */
function correction(data: number[], count: number): number[] {
  let divisor = [1];
  for (let i = 0; i < count; i++) {
    const next = [...divisor, 0];
    divisor.forEach((c, j) => { next[j + 1]! ^= times(c, EXP[i]!); });
    divisor = next;
  }
  const rest = [...data, ...new Array<number>(count).fill(0)];
  for (let i = 0; i < data.length; i++) {
    const lead = rest[i]!;
    divisor.forEach((c, j) => { rest[i + j]! ^= times(c, lead); });
  }
  return rest.slice(data.length);
}

// ---------- text to bits ----------
export const SHORT = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

function bitsOf(text: string, version: number): number[] {
  const out: number[] = [];
  const put = (value: number, count: number): void => { for (let i = count - 1; i >= 0; i--) out.push((value >> i) & 1); };
  if ([...text].every((c) => SHORT.includes(c))) {
    put(2, 4);
    put(text.length, version < 10 ? 9 : version < 27 ? 11 : 13);
    for (let i = 0; i < text.length; i += 2) {
      const a = SHORT.indexOf(text[i]!);
      if (i + 1 < text.length) put(a * 45 + SHORT.indexOf(text[i + 1]!), 11);
      else put(a, 6);
    }
  } else {
    const bytes = new TextEncoder().encode(text);
    put(4, 4);
    put(bytes.length, version < 10 ? 8 : 16);
    for (const b of bytes) put(b, 8);
  }
  return out;
}
/** Fills the data up, adds the correction and interleaves the blocks. */
function codewords(bits: number[], version: number, level: Level): number[] {
  const count = blocks(version, level), extra = correctionBytes(version, level), whole = capacity(version);
  const room = whole - count * extra;
  const padded = [...bits, ...new Array<number>(Math.min(4, room * 8 - bits.length)).fill(0)];
  while (padded.length % 8) padded.push(0);
  const data = Array.from({ length: padded.length / 8 }, (_, i) => parseInt(padded.slice(i * 8, i * 8 + 8).join(""), 2));
  for (let pad = 0xec; data.length < room; pad ^= 0xec ^ 0x11) data.push(pad);
  // the first blocks are one byte shorter if the bytes do not divide evenly
  const shorter = count - (room % count), length = Math.floor(room / count);
  const parts: number[][] = [];
  for (let i = 0, at = 0; i < count; i++) {
    const size = length + (i < shorter ? 0 : 1);
    parts.push(data.slice(at, at += size));
  }
  const checks = parts.map((p) => correction(p, extra));
  const mix = (rows: number[][], most: number): number[] => Array.from({ length: most }, (_, i) => rows.flatMap((r) => (i < r.length ? [r[i]!] : []))).flat();
  return [...mix(parts, length + 1), ...mix(checks, extra)];
}

// ---------- drawing ----------
/** `value` followed by the remainder of dividing it by `divisor` (the BCH codes of the format and the version). */
export function withCheck(value: number, divisor: number, checkBits: number): number {
  let rest = value << checkBits;
  for (let i = 31 - Math.clz32(rest); i >= checkBits; i = 31 - Math.clz32(rest)) rest ^= divisor << (i - checkBits);
  return (value << checkBits) | rest;
}
export const MASKS: ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

/** Everything but the data. `null` is a module that data will fill. */
export function frame(version: number): (boolean | null)[][] {
  const size = 4 * version + 17;
  const grid = Array.from({ length: size }, () => new Array<boolean | null>(size).fill(null));
  const set = (x: number, y: number, dark: boolean): void => { if (x >= 0 && y >= 0 && x < size && y < size) grid[y]![x] = dark; };
  for (let i = 8; i < size - 8; i++) { set(i, 6, i % 2 === 0); set(6, i, i % 2 === 0); }
  /** Rings around a centre: dark where the distance is in `dark`. */
  const rings = (cx: number, cy: number, radius: number, dark: number[]): void => {
    for (let y = -radius; y <= radius; y++) for (let x = -radius; x <= radius; x++) set(cx + x, cy + y, dark.includes(Math.max(Math.abs(x), Math.abs(y))));
  };
  const at = alignment(version), last = at[at.length - 1];
  for (const x of at) for (const y of at) if (!((x === 6 && y === 6) || (x === 6 && y === last) || (x === last && y === 6))) rings(x, y, 2, [0, 2]);
  for (const [x, y] of [[3, 3], [size - 4, 3], [3, size - 4]] as const) rings(x, y, 4, [0, 1, 3]);
  for (let i = 0; i < 9; i++) if (i !== 6) { set(i, 8, false); set(8, i, false); } // room for the format
  for (let i = 0; i < 8; i++) { set(size - 1 - i, 8, false); set(8, size - 1 - i, i === 7); }
  if (version >= 7) {
    const info = withCheck(version, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      const dark = ((info >> i) & 1) === 1, a = size - 11 + (i % 3), b = Math.floor(i / 3);
      set(a, b, dark);
      set(b, a, dark);
    }
  }
  return grid;
}
function drawFormat(grid: Modules, level: Level, mask: number): void {
  const size = grid.length, id = { L: 1, M: 0, Q: 3, H: 2 }[level];
  const info = withCheck((id << 3) | mask, 0x537, 10) ^ 0x5412;
  for (let i = 0; i < 15; i++) {
    const dark = ((info >> i) & 1) === 1;
    // once around the top left corner, once along the two others
    if (i < 6) grid[i]![8] = dark; else if (i < 8) grid[i + 1]![8] = dark; else grid[8]![i === 8 ? 7 : 14 - i] = dark;
    if (i < 8) grid[8]![size - 1 - i] = dark; else grid[size - 15 + i]![8] = dark;
  }
}
/** How hard a pattern is to read; the mask with the lowest number is used. */
function penalty(grid: Modules): number {
  const size = grid.length;
  let points = 0, dark = 0;
  for (const turned of [false, true]) {
    for (let a = 0; a < size; a++) {
      let line = "";
      for (let b = 0; b < size; b++) line += (turned ? grid[b]![a] : grid[a]![b]) ? "1" : "0";
      for (const run of line.match(/0{5,}|1{5,}/g) ?? []) points += run.length - 2;
      // what looks like the middle of a corner, with light next to it
      for (const like of ["10111010000", "00001011101"]) for (let i = line.indexOf(like); i >= 0; i = line.indexOf(like, i + 1)) points += 40;
    }
  }
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    const here = grid[y]![x]!;
    if (here) dark++;
    if (x && y && here === grid[y - 1]![x] && here === grid[y]![x - 1] && here === grid[y - 1]![x - 1]) points += 3;
  }
  return points + 10 * Math.floor(Math.abs((dark * 20) / (size * size) - 10));
}

/** The modules for data in their order: two columns at a time from the right, up and down in turn, around what is there. */
export function places(empty: (boolean | null)[][]): [x: number, y: number][] {
  const out: [number, number][] = [], size = empty.length;
  for (let right = size - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right--; // the timing column
    for (let i = 0; i < size; i++) for (const x of [right, right - 1]) {
      const y = up ? size - 1 - i : i;
      if (empty[y]![x] === null) out.push([x, y]);
    }
  }
  return out;
}

/** The smallest code that holds the text. */
export function qrCode(text: string, level: Level = "M"): QrCode {
  if (!text) throw new Error("nothing to encode");
  if (!LEVELS.includes(level)) throw new RangeError("unknown level");
  let version = 1, bits: number[] = [];
  for (; ; version++) {
    if (version > 40) throw new Error("too long for a QR code");
    bits = bitsOf(text, version);
    if (bits.length <= 8 * (capacity(version) - blocks(version, level) * correctionBytes(version, level))) break;
  }
  const bytes = codewords(bits, version, level), empty = frame(version), size = empty.length;
  const spots = places(empty);
  let best: Modules = [], lowest = Infinity;
  MASKS.forEach((mask, id) => {
    const grid = empty.map((row) => row.map(Boolean));
    spots.forEach(([x, y], i) => { grid[y]![x] = (((bytes[i >> 3] ?? 0) >> (7 - (i & 7))) & 1) === 1 !== mask(x, y); });
    drawFormat(grid, level, id);
    const points = penalty(grid);
    if (points < lowest) { lowest = points; best = grid; }
  });
  return { version, size, modules: best };
}

/** The dark modules as one SVG path, one unit per module. */
export const qrPath = (code: QrCode): string => code.modules.map((row, y) => {
  let out = "";
  for (let x = 0; x < code.size; x++) {
    if (!row[x]) continue;
    const from = x;
    while (row[x + 1]) x++;
    out += `M${from} ${y}h${x + 1 - from}v1H${from}z`;
  }
  return out;
}).join("");

/** What phones read as "join this network". */
export function wifiText(name: string, password: string, hidden = false): string {
  const safe = (s: string): string => s.replace(/[\\;,:"]/g, "\\$&");
  return `WIFI:T:${password ? "WPA" : "nopass"};S:${safe(name)};${password ? `P:${safe(password)};` : ""}${hidden ? "H:true;" : ""};`;
}
/** The network in such a text, or null. */
export function readWifi(text: string): { name: string; password: string } | null {
  if (!/^WIFI:/i.test(text)) return null;
  const part = (key: string): string => new RegExp(`(?:^WIFI:|;)${key}:((?:\\\\.|[^\\\\;])*)`, "i").exec(text)?.[1]!.replace(/\\(.)/g, "$1") ?? "";
  return part("S") ? { name: part("S"), password: part("P") } : null;
}
