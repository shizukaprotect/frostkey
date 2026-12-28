// Reads ZIP files (APPNOTE 6.3), as Office documents are. The browser unpacks the entries.
const damaged = (): Error => new Error("the document is damaged");
const MAX_ENTRY = 100 * 1024 * 1024;
export interface ZipFile { path: string; size: number; encrypted: boolean; read: () => Promise<Uint8Array<ArrayBuffer>> }
export const isZip = (b: Uint8Array): boolean => b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5);

/** Unpacks up to `most` bytes: a small file can hold gigabytes of nothing. */
export async function inflate(data: Uint8Array<ArrayBuffer>, format: "deflate-raw" | "deflate", most = MAX_ENTRY, partial = false): Promise<Uint8Array<ArrayBuffer>> {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream(format)).getReader(), parts: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > most) { void reader.cancel().catch(() => {}); throw new Error("the document unpacks to too much data"); }
      parts.push(value);
    }
  } catch (e) { if (!partial || !(e instanceof TypeError)) throw e instanceof TypeError ? damaged() : e; }
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

export function zipFiles(b: Uint8Array<ArrayBuffer>): ZipFile[] {
  const v = new DataView(b.buffer, b.byteOffset, b.length);
  let end = b.length - 22;
  while (end >= 0 && end > b.length - 65_558 && v.getUint32(end, true) !== 0x06054b50) end--;
  if (end < 0 || v.getUint32(end, true) !== 0x06054b50) throw damaged();
  const out: ZipFile[] = [], count = v.getUint16(end + 10, true);
  // data in front of the archive moves everything by the same distance
  let at = v.getUint32(end + 16, true);
  const shift = end - v.getUint32(end + 12, true) - at;
  at += shift;
  for (let i = 0; i < count; i++) {
    if (at < 0 || at + 46 > b.length || v.getUint32(at, true) !== 0x02014b50) throw damaged();
    const flags = v.getUint16(at + 8, true), method = v.getUint16(at + 10, true), packed = v.getUint32(at + 20, true), size = v.getUint32(at + 24, true);
    const name = v.getUint16(at + 28, true), local = v.getUint32(at + 42, true) + shift;
    out.push({
      path: new TextDecoder().decode(b.slice(at + 46, at + 46 + name)).replaceAll("\\", "/"), size, encrypted: (flags & 1) === 1,
      read: async () => {
        if (local + 30 > b.length || v.getUint32(local, true) !== 0x04034b50) throw damaged();
        const start = local + 30 + v.getUint16(local + 26, true) + v.getUint16(local + 28, true), data = b.slice(start, start + packed);
        if (data.length !== packed) throw damaged();
        if (method === 0) return data;
        if (method === 8) return inflate(data, "deflate-raw");
        throw damaged();
      },
    });
    at += 46 + name + v.getUint16(at + 30, true) + v.getUint16(at + 32, true);
  }
  return out;
}
