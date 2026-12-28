// The old container of Office files ("compound file", MS-CFB), the macros in it (MS-OVBA) and its document properties.
import { concat } from "./bytes.ts";

const damaged = (): Error => new Error("the document is damaged");
export interface OleFile { path: string; read: () => Uint8Array }
export const isOle = (b: Uint8Array): boolean => [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1].every((x, i) => b[i] === x);

/** Every stream with its path, such as Macros/VBA/ThisDocument. */
export function oleFiles(b: Uint8Array): OleFile[] {
  if (!isOle(b) || b.length < 512) throw damaged();
  const v = new DataView(b.buffer, b.byteOffset, b.length);
  const size = 1 << v.getUint16(30, true), small = 1 << v.getUint16(32, true), limit = v.getUint32(56, true);
  if ((size !== 512 && size !== 4096) || small !== 64) throw damaged();
  const most = Math.ceil(b.length / size), sector = (n: number): Uint8Array => b.subarray((n + 1) * size, (n + 2) * size);
  const numbers = (part: Uint8Array): number[] => { const d = new DataView(part.buffer, part.byteOffset, part.length); return Array.from({ length: part.length >> 2 }, (_, i) => d.getUint32(4 * i, true)); };
  // the table that says which sector follows which
  const tables = numbers(b.subarray(76, 512)).filter((n) => n < most);
  for (let next = v.getUint32(68, true), seen = 0; next < most && seen < most; seen++) {
    const list = numbers(sector(next));
    tables.push(...list.slice(0, -1).filter((n) => n < most));
    next = list.at(-1) ?? 0xffffffff;
  }
  const table = tables.flatMap((n) => numbers(sector(n)));
  const chain = (first: number, links: number[], end: number): number[] => {
    const out: number[] = [];
    for (let n = first; n < end; n = links[n] ?? 0xffffffff) { out.push(n); if (out.length > end) throw damaged(); }
    return out;
  };
  const load = (first: number): Uint8Array => concat(...chain(first, table, most).map(sector));
  const list = load(v.getUint32(48, true)), smallTable = numbers(load(v.getUint32(60, true)));
  const entry = (i: number): Uint8Array => list.subarray(128 * i, 128 * i + 128);
  if (list.length < 128) throw damaged();
  const field = (e: Uint8Array, at: number): number => new DataView(e.buffer, e.byteOffset, e.length).getUint32(at, true);
  const smallData = load(field(entry(0), 116));
  const out: OleFile[] = [], seen = new Set<number>();
  const visit = (i: number, path: string): void => {
    if (i >= list.length >> 7 || seen.has(i)) return;
    seen.add(i);
    const e = entry(i), length = Math.min(64, e[64]! + 256 * e[65]!), name = new TextDecoder("utf-16le").decode(e.slice(0, Math.max(0, length - 2)));
    visit(field(e, 68), path);
    if (e[66] === 1) visit(field(e, 76), `${path}${name}/`);
    else if (e[66] === 2) {
      const first = field(e, 116), bytes = field(e, 120);
      out.push({ path: path + name, read: () => (bytes < limit
        ? concat(...chain(first, smallTable, smallTable.length).map((n) => smallData.subarray(64 * n, 64 * n + 64)))
        : load(first)).subarray(0, bytes) });
    }
    visit(field(e, 72), path);
  };
  visit(field(entry(0), 76), "");
  return out;
}

/** MS-OVBA 2.4.1: chunks of up to 4096 bytes, made of literals and copies of what came before. */
export function unpackVba(b: Uint8Array): Uint8Array {
  if (b[0] !== 1) throw damaged();
  const out: number[] = [];
  for (let at = 1; at + 2 <= b.length;) {
    const head = b[at]! + 256 * b[at + 1]!, end = Math.min(b.length, at + (head & 0xfff) + 3), start = out.length;
    at += 2;
    if (!(head & 0x8000)) { for (; at < end; at++) out.push(b[at]!); continue; }
    while (at < end) {
      const flags = b[at++]!;
      for (let bit = 0; bit < 8 && at < end; bit++) {
        if (!((flags >> bit) & 1)) { out.push(b[at++]!); continue; }
        const token = b[at]! + 256 * (b[at + 1] ?? 0), split = Math.max(4, Math.ceil(Math.log2(Math.max(1, out.length - start))));
        at += 2;
        const back = (token >> (16 - split)) + 1;
        if (back > out.length) throw damaged();
        for (let n = (token & (0xffff >> split)) + 3; n > 0; n--) out.push(out[out.length - back]!);
      }
    }
  }
  return Uint8Array.from(out);
}

/** The source of every macro module below `files`. */
export function macrosIn(files: OleFile[]): { name: string; code: string }[] {
  const out: { name: string; code: string }[] = [];
  for (const dir of files.filter((f) => /(^|\/)VBA\/dir$/i.test(f.path))) {
    const base = dir.path.slice(0, -3), d = unpackVba(dir.read()), v = new DataView(d.buffer, d.byteOffset, d.length);
    let page = 1252, name = "", stream = "";
    const text = (part: Uint8Array): string => { try { return new TextDecoder(`windows-${page}`).decode(part); } catch { return new TextDecoder("windows-1252").decode(part); } };
    for (let at = 0; at + 6 <= d.length;) {
      const id = v.getUint16(at, true), length = v.getUint32(at + 2, true) + (id === 9 ? 2 : 0), part = d.subarray(at + 6, at + 6 + length);
      if (id === 3 && length === 2) page = part[0]! + 256 * part[1]!;
      if (id === 0x19) name = text(part);
      if (id === 0x1a) stream = text(part);
      if (id === 0x32) stream = new TextDecoder("utf-16le").decode(part);
      if (id === 0x31 && length === 4) {
        const file = files.find((f) => f.path.toLowerCase() === (base + stream).toLowerCase());
        try { if (file) out.push({ name: name || stream, code: text(unpackVba(file.read().subarray(v.getUint32(at + 6, true)))) }); } catch { out.push({ name: name || stream, code: "" }); }
      }
      at += 6 + length;
    }
  }
  return out;
}

/** Text and times of a property stream (MS-OLEPS), by their number. */
export function oleProperties(b: Uint8Array): Map<number, string | Date> {
  const out = new Map<number, string | Date>(), v = new DataView(b.buffer, b.byteOffset, b.length);
  try {
    const start = v.getUint32(44, true), count = Math.min(200, v.getUint32(start + 4, true));
    const at = Array.from({ length: count }, (_, i) => [v.getUint32(start + 8 + 8 * i, true), start + v.getUint32(start + 12 + 8 * i, true)] as const);
    const page = at.find(([id]) => id === 1), code = page ? v.getUint16(page[1] + 4, true) : 1252;
    for (const [id, p] of at) {
      const type = v.getUint32(p, true), n = v.getUint32(p + 4, true);
      const label = code === 65001 ? "utf-8" : code === 1200 ? "utf-16le" : `windows-${code}`;
      if (type === 0x1e) { let d: TextDecoder; try { d = new TextDecoder(label); } catch { d = new TextDecoder("windows-1252"); } out.set(id, d.decode(b.slice(p + 8, p + 8 + n)).replace(/\0[\s\S]*$/, "")); }
      if (type === 0x1f) out.set(id, new TextDecoder("utf-16le").decode(b.slice(p + 8, p + 8 + 2 * n)).replace(/\0[\s\S]*$/, ""));
      if (type === 0x40) { const time = Number(v.getBigUint64(p + 4, true) / 10_000n) - 11_644_473_600_000; if (time > 0) out.set(id, new Date(time)); }
    }
  } catch { /* what was read so far */ }
  return out;
}
