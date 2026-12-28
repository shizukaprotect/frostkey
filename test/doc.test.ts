import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inspectDocument, type DocReport } from "../src/doc.ts";
import { oleFiles, unpackVba } from "../src/ole.ts";
import { inflate, zipFiles } from "../src/zip.ts";

const docs = JSON.parse(readFileSync(new URL("./fixtures/docs.json", import.meta.url), "utf8")) as Record<string, string>;
const load = (name: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(docs[name]!, "base64"));
const codes = (r: DocReport): string[] => r.findings.map((f) => f.code).sort();
const about = (r: DocReport, key: string): unknown => r.about.find((a) => a.key === key)?.value;
const bytes = (text: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(text, "latin1"));

/** A compound file with big streams only, which is all these tests need. */
function ole(files: Record<string, Uint8Array>): Uint8Array<ArrayBuffer> {
  const S = 512, names = Object.keys(files), folders = [...new Set(names.flatMap((n) => n.split("/").slice(0, -1).map((_, i, all) => all.slice(0, i + 1).join("/"))))];
  const all = ["", ...folders, ...names], entries = all.map(() => new Uint8Array(128)), data: Uint8Array[] = [], table: number[] = [0xfffffffd];
  const put = (b: Uint8Array): number => {
    const n = Math.max(1, Math.ceil(b.length / S)), first = table.length, padded = new Uint8Array(n * S);
    padded.set(b);
    data.push(padded);
    for (let i = 0; i < n; i++) table.push(i + 1 < n ? first + i + 1 : 0xfffffffe);
    return first;
  };
  for (const e of entries) for (const at of [68, 72, 76]) new DataView(e.buffer).setUint32(at, 0xffffffff, true);
  all.forEach((path, i) => {
    const e = entries[i]!, v = new DataView(e.buffer), name = i ? path.split("/").at(-1)! : "Root Entry";
    [...name].forEach((c, k) => v.setUint16(2 * k, c.charCodeAt(0), true));
    v.setUint16(64, 2 * name.length + 2, true);
    e[66] = i === 0 ? 5 : files[path] ? 2 : 1;
    // the children of a folder as a list, each one the right neighbour of the last
    const children = all.map((_, k) => k).filter((k) => k && all[k]!.split("/").slice(0, -1).join("/") === path && (i === 0 || !files[path]));
    if (children.length) v.setUint32(76, children[0]!, true);
    children.forEach((k, n) => { new DataView(entries[k]!.buffer).setUint32(72, children[n + 1] ?? 0xffffffff, true); });
  });
  all.forEach((path, i) => { const v = new DataView(entries[i]!.buffer), f = files[path]; v.setUint32(116, f ? put(f) : 0xfffffffe, true); v.setUint32(120, f?.length ?? 0, true); });
  // reading the neighbours needs them before the streams are written, so the list comes last
  const first = put(new Uint8Array(Buffer.concat(entries))), head = new Uint8Array(S), v = new DataView(head.buffer);
  head.set([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
  for (const [at, x] of [[24, 0x3e], [26, 3], [28, 0xfffe], [30, 9], [32, 6]] as const) v.setUint16(at, x, true);
  for (const [at, x] of [[44, 1], [48, first], [56, 0], [60, 0xfffffffe], [68, 0xfffffffe]] as const) v.setUint32(at, x, true);
  for (let i = 0; i < 109; i++) v.setUint32(76 + 4 * i, i ? 0xffffffff : 0, true);
  const fat = new Uint8Array(S), f = new DataView(fat.buffer);
  assert.ok(table.length <= 128);
  for (let i = 0; i < 128; i++) f.setUint32(4 * i, table[i] ?? 0xffffffff, true);
  return new Uint8Array(Buffer.concat([head, fat, ...data]));
}
const packed = (b: Uint8Array): Uint8Array => { // literals only
  const out = [1];
  for (let at = 0; at < b.length; at += 3600) {
    const body: number[] = [], part = b.subarray(at, at + 3600);
    for (let i = 0; i < part.length; i += 8) body.push(0, ...part.subarray(i, i + 8));
    const head = 0xb000 | (body.length + 2 - 3);
    out.push(head & 255, head >> 8, ...body);
  }
  return Uint8Array.from(out);
};
const record = (id: number, data: Uint8Array | number[], extra = 0): number[] => [id & 255, id >> 8, (data.length - extra) & 255, (data.length - extra) >> 8, 0, 0, ...data];
function project(modules: Record<string, string>, base: string): Record<string, Uint8Array> {
  const dir = [...record(3, [0xe6, 0x04]), ...record(9, [1, 0, 0, 0, 2, 0], 2)], out: Record<string, Uint8Array> = {};
  for (const [name, code] of Object.entries(modules)) {
    dir.push(...record(0x19, bytes(name)), ...record(0x1a, bytes(name)), ...record(0x31, [5, 0, 0, 0]));
    out[`${base}VBA/${name}`] = Uint8Array.from([9, 9, 9, 9, 9, ...packed(new Uint8Array(Buffer.from(code, "latin1")))]);
  }
  return { ...out, [`${base}VBA/dir`]: packed(Uint8Array.from(dir)) };
}

test("the examples of MS-OVBA unpack", () => {
  const hex = (s: string): Uint8Array => Uint8Array.from(s.split(" "), (x) => parseInt(x, 16));
  assert.equal(Buffer.from(unpackVba(hex("01 2F B0 00 23 61 61 61 62 63 64 65 82 66 00 70 61 67 68 69 6A 01 38 08 61 6B 6C 00 30 6D 6E 6F 70 06 71 02 70 04 10 72 73 74 75 76 10 77 78 79 7A 00 3C"))).toString(), "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa");
  assert.equal(Buffer.from(unpackVba(hex("01 03 B0 02 61 45 00"))).toString(), "a".repeat(73));
});

test("macros of an old document, with what they can do", async () => {
  const code = 'Attribute VB_Name = "ThisDocument"\r\nSub AutoOpen()\r\n  CreateObject("WScript.Shell").Run "x"\r\nEnd Sub\r\n' + "' filler\r\n".repeat(500);
  const doc = ole({ WordDocument: new Uint8Array(600), ...project({ ThisDocument: code, Modul1: "Sub a()\r\nEnd Sub" }, "Macros/") });
  assert.deepEqual(oleFiles(doc).map((f) => f.path).sort(), ["Macros/VBA/Modul1", "Macros/VBA/ThisDocument", "Macros/VBA/dir", "WordDocument"]);
  const r = await inspectDocument(doc);
  assert.equal(r.kind, "Word");
  assert.deepEqual(codes(r), ["auto-macro", "macro", "macro-danger"]);
  assert.equal(r.macros.find((m) => m.name === "ThisDocument")!.code, code);
  const quiet = await inspectDocument(ole({ WordDocument: new Uint8Array(600), ...project({ A: "Sub b()\r\n  x = 1\r\nEnd Sub" }, "Macros/") }));
  assert.deepEqual(codes(quiet), ["macro"]);
});

test("old Excel sheets, and encrypted files", async () => {
  const sheet = (state: number, type: number, name: string): number[] => { const b = [0, 0, 0, 0, state, type, name.length, 0, ...bytes(name)]; return [0x85, 0, b.length, 0, ...b]; };
  const r = await inspectDocument(ole({ Workbook: Uint8Array.from([9, 8, 4, 0, 0, 6, 5, 0, ...sheet(0, 0, "A"), ...sheet(2, 0, "Gizli"), ...sheet(0, 1, "Makro"), 0x0a, 0, 0, 0]) }));
  assert.deepEqual(r.findings, [{ code: "hidden-sheet", bad: false, detail: "Gizli" }, { code: "old-macro", bad: true, detail: "Makro" }]);
  assert.deepEqual(codes(await inspectDocument(ole({ EncryptedPackage: new Uint8Array(10), EncryptionInfo: new Uint8Array(10) }))), ["encrypted"]);
});

test("new Office files", async () => {
  const r = await inspectDocument(load("remote.docx"));
  assert.deepEqual(codes(r), ["changes", "dde", "hidden-text", "remote-image", "template"]);
  assert.deepEqual(r.links, ["https://example.com/?a=1&b=2"]);
  assert.deepEqual([about(r, "author"), about(r, "editor"), about(r, "created")], ["Ada & Can", "Can", new Date("2026-01-02T03:04:05Z")]);
  assert.deepEqual((await inspectDocument(load("plain.docx"))).findings, []);
  assert.deepEqual((await inspectDocument(load("sheets.xlsx"))).findings, [{ code: "hidden-sheet", bad: false, detail: "Gizli" }, { code: "old-macro", bad: true }]);
});

test("PDF, also with objects in compressed streams and names in disguise", async () => {
  for (const name of ["script.pdf", "packed.pdf"]) {
    const r = await inspectDocument(load(name));
    assert.deepEqual(codes(r), ["script"], name);
    assert.deepEqual(r.links, ["https://example.com/(a)"]);
    assert.deepEqual([about(r, "author"), about(r, "created")], ["Ada Şen", new Date("2026-01-02T00:04:05Z")]);
  }
  const text = Buffer.from(load("script.pdf")).toString("latin1");
  assert.deepEqual(codes(await inspectDocument(bytes(text.replaceAll("/JavaScript", "/Java#53cript").replaceAll("/JS", "/#4a#53")))), ["script"]);
  assert.deepEqual(codes(await inspectDocument(bytes(`${text}\n%%EOF`))), ["older", "script"]);
  assert.deepEqual((await inspectDocument(load("plain.pdf"))).findings, []);
  assert.deepEqual((await inspectDocument(load("attached.pdf"))).findings, [{ code: "embedded", bad: false, detail: "ek.exe" }]);
  assert.deepEqual((await inspectDocument(bytes("%PDF-1.4\n1 0 obj\n(see /JavaScript and /Launch)\nendobj\n%%EOF"))).findings, [], "words in a text are no names");
});

test("RTF", async () => {
  const r = await inspectDocument(bytes('{\\rtf1{\\info{\\author Ada}}{\\*\\template http://bad.example/a.dotm}{\\object\\objemb{\\*\\objdata 0105}}{\\field{\\*\\fldinst{HYPERLINK "https://example.com/"}}}}'));
  assert.deepEqual(codes(r), ["embedded", "template"]);
  assert.deepEqual([r.links, about(r, "author")], [["https://example.com/"], "Ada"]);
});

test("damaged and foreign files end with an error, not with silence", async () => {
  for (const name of ["remote.docx", "script.pdf"]) for (let n = 0; n < load(name).length; n += 37) {
    try { await inspectDocument(load(name).slice(0, n)); } catch (e) { assert.match((e as Error).message, /damaged|not supported/); }
  }
  const doc = ole({ WordDocument: new Uint8Array(600), ...project({ A: "x" }, "Macros/") });
  for (let i = 0; i < doc.length; i += 3) {
    const b = doc.slice();
    b[i]! ^= 0xff;
    try { await inspectDocument(b); } catch (e) { assert.ok(e instanceof RangeError || /damaged|not supported/.test((e as Error).message), String(e)); }
  }
  await assert.rejects(inspectDocument(bytes("hello")), /not supported/);
  await assert.rejects(inspectDocument(new Uint8Array(0)), /not supported/);
  assert.throws(() => zipFiles(bytes("PK\u0003\u0004")), /damaged/);
  const bomb = new Uint8Array(await new Response(new Blob([new Uint8Array(5_000_000)]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
  await assert.rejects(inflate(bomb, "deflate-raw", 1_000_000), /too much/);
});
