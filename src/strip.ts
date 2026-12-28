// Writes only the parts of an image that are needed to show it. The code lists what stays, not what goes:
// every part it does not know, and everything after the end of the image, is dropped. The picture itself
// is not compressed again. Ported from the class Strip of FotoShizu (also by shizukaprotect).
import { concat } from "./bytes.ts";

export type Found = "place" | "device" | "date" | "attached" | "other";
export type ImageKind = "jpg" | "png" | "webp" | "gif";
export interface Cleaned { kind: ImageKind; data: Uint8Array<ArrayBuffer>; found: Set<Found> }

const PNG = [0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10];
const PNG_KEPT = new Set("IHDR PLTE IDAT IEND tRNS gAMA cHRM sRGB iCCP cICP mDCV cLLI sBIT bKGD pHYs acTL fcTL fdAT".split(" "));
const WEBP_KEPT = new Set(["VP8X", "ICCP", "ANIM", "ANMF", "ALPH", "VP8 ", "VP8L"]);
const FRAME_KEPT = new Set(["ALPH", "VP8 ", "VP8L"]);
const MAKE = 0x010f, MODEL = 0x0110, ORIENTATION = 0x0112, CHANGED = 0x0132, EXIF = 0x8769, GPS = 0x8825, TAKEN = 0x9003;

const broken = (): Error => new Error("the image is damaged or cut off");
/** Reads past the end count as damage instead of giving `undefined`. */
class Bytes {
  readonly b: Uint8Array;
  constructor(b: Uint8Array) { this.b = b; }
  u8(at: number): number { const v = this.b[at]; if (v === undefined) throw broken(); return v; }
  u16(at: number): number { return this.u8(at) * 256 + this.u8(at + 1); }
  u32(at: number): number { return this.u16(at) * 65_536 + this.u16(at + 2); }
  little(at: number): number { return this.u8(at) + this.u8(at + 1) * 256 + this.u8(at + 2) * 65_536 + this.u8(at + 3) * 16_777_216; }
  name(at: number): string { return String.fromCharCode(this.u8(at), this.u8(at + 1), this.u8(at + 2), this.u8(at + 3)); }
  starts(at: number, text: string): boolean { return [...text].every((c, i) => this.b[at + i] === c.charCodeAt(0)); }
  cut(from: number, to: number): Uint8Array { if (to > this.b.length || from > to) throw broken(); return this.b.subarray(from, to); }
}
const latin = (text: string): Uint8Array => Uint8Array.from(text, (c) => c.charCodeAt(0));

export function imageKind(b: Uint8Array): ImageKind | null {
  const r = new Bytes(b);
  if (b[0] === 0xff && b[1] === 0xd8) return "jpg";
  if (PNG.every((x, i) => b[i] === x)) return "png";
  if (r.starts(0, "RIFF") && r.starts(8, "WEBP")) return "webp";
  return r.starts(0, "GIF87a") || r.starts(0, "GIF89a") ? "gif" : null;
}

const CRC = Uint32Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; });
function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (const x of b) c = CRC[(c ^ x) & 255]! ^ (c >>> 8);
  return ~c >>> 0;
}
const big = (n: number): Uint8Array => Uint8Array.of(n >>> 24, n >>> 16, n >>> 8, n);
function pngChunk(name: string, body: Uint8Array): Uint8Array {
  const whole = concat(latin(name), body);
  return concat(big(body.length), whole, big(crc32(whole)));
}
const riff = (name: string, body: Uint8Array): Uint8Array =>
  concat(latin(name), Uint8Array.of(body.length, body.length >>> 8, body.length >>> 16, body.length >>> 24), body, new Uint8Array(body.length & 1));
const segment = (marker: number, body: Uint8Array): Uint8Array => concat(Uint8Array.of(0xff, marker, (body.length + 2) >> 8, body.length + 2), body);
/** The smallest EXIF that keeps a photo from lying on its side. */
const onlyOrientation = (value: number): Uint8Array => Uint8Array.of(0x4d, 0x4d, 0, 42, 0, 0, 0, 8, 0, 1, 1, 0x12, 0, 3, 0, 0, 0, 1, 0, value, 0, 0, 0, 0, 0, 0);

// ---------- EXIF ----------
class Tiff {
  readonly first: number;
  private readonly r: Bytes;
  private readonly le: boolean;
  constructor(b: Uint8Array) {
    this.r = new Bytes(b);
    this.le = b[0] === 0x49;
    if (b.length < 14 || this.number(2, 2) !== 42) throw broken();
    this.first = this.number(4, 4);
  }
  number(at: number, length: 2 | 4): number {
    let v = 0;
    for (let i = 0; i < length; i++) v = v * 256 + this.r.u8(this.le ? at + length - 1 - i : at + i);
    return v;
  }
  private entry(table: number, tag: number): number {
    const count = this.number(table, 2);
    for (let i = 0; i < count; i++) if (this.number(table + 2 + i * 12, 2) === tag) return table + 2 + i * 12;
    return -1;
  }
  has(table: number, tag: number): boolean { return this.entry(table, tag) >= 0; }
  value(table: number, tag: number): number {
    const at = this.entry(table, tag);
    return at < 0 ? 0 : this.number(at + 8, this.number(at + 2, 2) === 3 ? 2 : 4);
  }
}
function orientationOf(b: Uint8Array): number {
  try {
    const tiff = new Tiff(b), value = tiff.value(tiff.first, ORIENTATION);
    return value >= 1 && value <= 8 ? value : 1;
  } catch { return 1; }
}
/** Only read to say what was there. Damaged or not, it goes. */
function readExif(b: Uint8Array, found: Set<Found>): void {
  const here = new Set<Found>();
  try {
    const tiff = new Tiff(b), first = tiff.first;
    if (tiff.number(first, 2) === 1 && tiff.has(first, ORIENTATION)) return; // nothing private
    if (tiff.has(first, MAKE) || tiff.has(first, MODEL)) here.add("device");
    if (tiff.has(first, CHANGED)) here.add("date");
    const more = tiff.value(first, EXIF), place = tiff.value(first, GPS);
    if (more && tiff.has(more, TAKEN)) here.add("date");
    if (place && tiff.has(place, 2)) here.add("place");
  } catch { here.add("other"); }
  if (!here.size) here.add("other");
  for (const f of here) found.add(f);
}

// ---------- JPEG ----------
function jpegOrientation(r: Bytes): number {
  for (let at = 2; at + 4 <= r.b.length && r.b[at + 1] !== 0xda && r.b[at + 1] !== 0xd9;) {
    if (r.b[at] !== 0xff || r.b[at + 1] === 0xff) { at++; continue; }
    const size = r.u16(at + 2);
    if (r.b[at + 1] === 0xe1 && size > 10 && at + 2 + size <= r.b.length && r.starts(at + 4, "Exif\0")) return orientationOf(r.cut(at + 10, at + 2 + size));
    at += 2 + size;
  }
  return 1;
}
function jpegKept(r: Bytes, marker: number, at: number, size: number, found: Set<Found>): boolean {
  if (marker === 0xe0) return size >= 14 && r.starts(at, "JFIF\0");
  if (marker === 0xe2 && r.starts(at, "ICC_PROFILE\0")) return true; // the colours depend on it
  if (marker === 0xee) return size === 12 && r.starts(at, "Adobe"); // says how the colours are stored
  if (marker === 0xe1 && size >= 6 && r.starts(at, "Exif\0")) { readExif(r.cut(at + 6, at + size), found); return false; }
  if (marker >= 0xc0 && marker <= 0xdf) return true; // tables, frame and scan headers
  found.add("other");
  return false;
}
function jpeg(r: Bytes, out: Uint8Array[], found: Set<Found>): void {
  const orientation = jpegOrientation(r);
  out.push(r.cut(0, 2));
  if (orientation !== 1) out.push(segment(0xe1, concat(latin("Exif\0\0"), onlyOrientation(orientation))));
  let picture = false;
  for (let at = 2; ;) {
    while (r.u8(at) !== 0xff) at++; // some files have stray bytes between the parts; they go too
    while (r.u8(at + 1) === 0xff) at++;
    const marker = r.u8(at + 1);
    at += 2;
    if (marker === 0xd9) {
      if (!picture) throw broken();
      out.push(Uint8Array.of(0xff, 0xd9));
      if (rest(r, at)) found.add("attached"); // the video of a motion photo, a second picture
      return;
    }
    if (marker < 0x02 || (marker >= 0xd0 && marker <= 0xd8)) throw broken();
    const size = r.u16(at);
    if (size < 2) throw broken();
    const body = r.cut(at, at + size);
    if (jpegKept(r, marker, at + 2, size - 2, found)) {
      if (marker === 0xe0) { // without the thumbnail
        const head = r.b.slice(at + 2, at + 16);
        if (head[12] || head[13]) found.add("other");
        head[12] = head[13] = 0;
        out.push(segment(0xe0, head));
      } else out.push(Uint8Array.of(0xff, marker), body);
    }
    at += size;
    if (marker !== 0xda) continue;
    picture = true;
    const start = at;
    for (; ; at++) {
      if (r.u8(at) !== 0xff) continue;
      const next = r.u8(at + 1);
      if (next !== 0 && !(next >= 0xd0 && next <= 0xd7)) break;
    }
    out.push(r.cut(start, at));
  }
}

// ---------- PNG ----------
function png(r: Bytes, out: Uint8Array[], found: Set<Found>): void {
  out.push(r.cut(0, 8));
  for (let at = 8; ;) {
    const size = r.u32(at), name = r.name(at + 4), next = at + 12 + size;
    const whole = r.cut(at, next);
    if (PNG_KEPT.has(name)) out.push(whole);
    else if (name === "eXIf") {
      const body = r.cut(at + 8, at + 8 + size), orientation = orientationOf(body);
      readExif(body, found);
      if (orientation !== 1) out.push(pngChunk("eXIf", onlyOrientation(orientation)));
    } else if (/^[A-Z]/.test(name)) throw broken(); // the picture would be drawn wrong without it
    else found.add(name === "tIME" ? "date" : "other");
    at = next;
    if (name === "IEND") {
      if (rest(r, at)) found.add("attached");
      return;
    }
  }
}

// ---------- WebP ----------
function webp(r: Bytes, out: Uint8Array[], found: Set<Found>): void {
  const end = 8 + r.little(4);
  if (end > r.b.length) throw broken();
  if (rest(r, end)) found.add("attached");
  let orientation = 1;
  const chunks = (from: number, to: number, kept: Set<string>): Uint8Array[] => {
    const parts: Uint8Array[] = [];
    for (let at = from; at + 8 <= to;) {
      const name = r.name(at), size = r.little(at + 4), start = at + 8;
      if (start + size > to) throw broken();
      const body = r.cut(start, start + size);
      if (name === "EXIF") {
        const tiff = r.starts(start, "Exif\0\0") ? body.subarray(6) : body;
        readExif(tiff, found);
        orientation = orientationOf(tiff);
      } else if (!kept.has(name)) found.add("other");
      else if (name === "ANMF") { // a frame holds chunks of its own
        if (size < 16) throw broken();
        parts.push(riff(name, concat(body.subarray(0, 16), ...chunks(start + 16, start + size, FRAME_KEPT))));
      } else parts.push(riff(name, body));
      at = start + size + (size & 1);
    }
    return parts;
  };
  const parts = chunks(12, end, WEBP_KEPT);
  if (!parts.length) throw broken();
  let whole = concat(...parts);
  if (new Bytes(whole).starts(0, "VP8X") && whole.length >= 18) {
    whole[8]! &= ~0x0c; // the flags for EXIF and XMP
    if (orientation !== 1) {
      whole[8]! |= 0x08;
      whole = concat(whole, riff("EXIF", onlyOrientation(orientation)));
    }
  }
  out.push(riff("RIFF", concat(latin("WEBP"), whole)));
}

// ---------- GIF ----------
function gif(r: Bytes, out: Uint8Array[], found: Set<Found>): void {
  const palette = (flags: number): number => (flags & 0x80 ? 3 << ((flags & 7) + 1) : 0);
  const blocks = (at: number): number => { while (r.u8(at)) at += 1 + r.u8(at); return at + 1; };
  let at = 13 + palette(r.u8(10));
  out.push(r.cut(0, at));
  for (; ;) {
    const start = at, type = r.u8(at);
    if (type === 0x3b) {
      out.push(Uint8Array.of(0x3b));
      if (rest(r, at + 1)) found.add("attached");
      return;
    }
    let keep = true;
    if (type === 0x2c) at = blocks(at + 11 + palette(r.u8(at + 9)));
    else if (type === 0x21) { // timing and repetition stay; comments and other extensions go
      const label = r.u8(at + 1);
      keep = label === 0xf9 || (label === 0xff && (r.starts(at + 3, "NETSCAPE2.0") || r.starts(at + 3, "ANIMEXTS1.0")));
      at = blocks(at + 2);
    } else throw broken();
    if (keep) out.push(r.cut(start, at));
    else found.add("other");
  }
}

/** Is there anything but zeros after the image? */
function rest(r: Bytes, at: number): boolean {
  for (; at < r.b.length; at++) if (r.b[at]) return true;
  return false;
}

export function cleanImage(input: Uint8Array): Cleaned {
  const kind = imageKind(input);
  if (!kind) throw new Error("only JPEG, PNG, WebP and GIF images can be cleaned");
  const out: Uint8Array[] = [], found = new Set<Found>();
  ({ jpg: jpeg, png, webp, gif })[kind](new Bytes(input), out, found);
  return { kind, data: concat(...out), found };
}
