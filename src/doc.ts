// Looks into Office, OpenDocument, RTF and PDF files for what one does not see when opening them: macros and scripts,
// parts that load something from elsewhere, attached files, hidden content, and who wrote them. Finding nothing does not
// make a document safe.
import { isOle, macrosIn, oleFiles, oleProperties, type OleFile } from "./ole.ts";
import { inflate, isZip, zipFiles, type ZipFile } from "./zip.ts";

export type DocFinding =
  | "macro" | "auto-macro" | "macro-danger" | "old-macro" | "template" | "remote-object" | "remote-image" | "dde" | "embedded" | "active-x" | "encrypted"
  | "hidden-sheet" | "hidden-slide" | "hidden-text" | "changes" | "comments" | "notes" | "linked-file"
  | "script" | "launch" | "sends" | "media" | "older" | "redaction";
export interface DocReport {
  kind: string;
  findings: { code: DocFinding; bad: boolean; detail?: string }[];
  about: { key: "title" | "author" | "editor" | "company" | "manager" | "program" | "created" | "changed"; value: string | Date }[];
  links: string[];
  macros: { name: string; code: string }[];
}
type Bytes = Uint8Array<ArrayBuffer>;

class Builder {
  readonly report: DocReport;
  constructor(kind: string) { this.report = { kind, findings: [], about: [], links: [], macros: [] }; }
  add(code: DocFinding, bad: boolean, detail = ""): void {
    const old = this.report.findings.find((f) => f.code === code);
    if (!old) this.report.findings.push({ code, bad, ...(detail ? { detail } : {}) });
    else if (detail && !(old.detail ?? "").includes(detail) && (old.detail ?? "").length < 300) old.detail = old.detail ? `${old.detail}, ${detail}` : detail;
  }
  tell(key: DocReport["about"][number]["key"], value: string | Date | undefined): void {
    const v = typeof value === "string" ? value.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim().slice(0, 300) : value;
    if (v && !this.report.about.some((a) => a.key === key)) this.report.about.push({ key, value: v });
  }
  time(key: "created" | "changed", text: string | undefined): void { const d = new Date(text ?? ""); if (!Number.isNaN(d.getTime())) this.tell(key, d); }
  link(url: string): void { if (/^(https?|ftp|file|mailto):/i.test(url) && !this.report.links.includes(url) && this.report.links.length < 200) this.report.links.push(url); }
  macros(list: DocReport["macros"]): void {
    this.report.macros.push(...list);
    this.add("macro", true);
    this.report.findings.find((f) => f.code === "macro")!.detail = this.report.macros.map((m) => m.name).join(", ").slice(0, 200);
    // the lines that Office writes itself say nothing
    const code = list.map((m) => m.code.replace(/^Attribute .*$/gm, "").replace(/ _\r?\n/g, " ")).join("\n");
    const auto = code.match(/\b(auto_?(open|close|exec|exit|new)|(document|workbook|presentation)_(open|close|beforeclose|new|activate|beforesave)|\w+_(layout|painted|mousemove|gotfocus))\b/gi);
    if (auto) this.add("auto-macro", true, [...new Set(auto.map((a) => a.toLowerCase()))].slice(0, 5).join(", "));
    const danger = code.match(/\b(shell|shellexecute\w*|createobject|getobject|wscript(\.shell)?|powershell|cmd(\.exe)?\s*\/c|mshta|regsvr32|rundll32|certutil|urldownloadtofile\w*|(win|server)?xmlhttp\w*|winhttp\w*|adodb\.stream|callbyname|virtualalloc\w*|createthread|rtlmovememory|regwrite|environ|savetofile|executeexcel4macro)\b/gi);
    if (danger) this.add("macro-danger", true, [...new Set(danger.map((a) => a.toLowerCase()))].slice(0, 8).join(", "));
  }
}

// ---------- XML, as far as it is needed ----------
const decodeXml = (b: Uint8Array): string => new TextDecoder(b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "utf-8").decode(b);
const unescape = (s: string): string => s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|(lt|gt|amp|quot|apos));/gi, (all, hex: string, dec: string, name: string) => {
  const code = hex ? parseInt(hex, 16) : dec ? Number(dec) : { lt: 60, gt: 62, amp: 38, quot: 34, apos: 39 }[name.toLowerCase() as "lt"];
  return code <= 0x10ffff ? String.fromCodePoint(code) : all;
});
const inner = (xml: string, tag: string): string | undefined => { const m = new RegExp(`<(?:[\\w-]+:)?${tag}(?:\\s[^>]*)?>([^<]*)<`).exec(xml); return m ? unescape(m[1]!) : undefined; };
const attributes = (tag: string): Record<string, string> => Object.fromEntries([...tag.matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)].map((m) => [m[1]!.replace(/^.*:/, ""), unescape(m[2] ?? m[3] ?? "")]));
const tags = (xml: string, name: string): Record<string, string>[] => [...xml.matchAll(new RegExp(`<(?:[\\w-]+:)?${name}(\\s[^>]*)?/?>`, "g"))].map((m) => attributes(m[1] ?? ""));
/** An element that turns something on: <w:vanish/>, but not <w:vanish w:val="0"/>. */
const turnedOn = (xml: string, name: string): boolean => tags(xml, name).some((a) => !/^(0|false|off|none)$/i.test(a["val"] ?? "1"));

// ---------- Office since 2007, and OpenDocument ----------
async function office(b: Bytes): Promise<DocReport> {
  const files = zipFiles(b), paths = files.map((f) => f.path), has = (re: RegExp): boolean => paths.some((p) => re.test(p));
  const kind = has(/^word\//) ? "Word" : has(/^xl\//) ? "Excel" : has(/^ppt\//) ? "PowerPoint" : has(/^(content|styles)\.xml$/) && has(/^META-INF\/manifest\.xml$/) ? "OpenDocument" : "";
  if (!kind) throw new Error("this kind of file is not supported");
  const out = new Builder(kind);
  let budget = 400 * 1024 * 1024;
  const xml = async (f: ZipFile): Promise<string> => { if ((budget -= f.size) < 0) throw new Error("the document unpacks to too much data"); return decodeXml(await f.read()); };
  for (const f of files) {
    const p = f.path;
    if (/vbaProject[^/]*\.bin$/i.test(p)) {
      try { out.macros(macrosIn(oleFiles(await f.read()))); } catch { out.add("macro", true); }
    } else if (/^xl\/(macrosheets|intlmacrosheets|dialogsheets)\/[^/]+\.(xml|bin)$/i.test(p)) out.add("old-macro", true);
    else if (/\/embeddings\/[^/]+$|^Object [^/]*\/content\.xml$|^ObjectReplacements\//i.test(p) && !/^ObjectR/.test(p)) out.add("embedded", /\.bin$/i.test(p), p.replace(/^.*embeddings\//, ""));
    else if (/\/activeX\/[^/]+\.xml$/i.test(p)) out.add("active-x", true);
    else if (/^(Basic|Scripts)\/.*\.(xml|py|js|bsh)$/i.test(p) && !/script-l[bc]\.xml$/i.test(p)) { // every document of LibreOffice has empty ones
      const code = await xml(f), name = p.split("/").at(-1)!;
      if (!/\.xml$/i.test(p)) out.macros([{ name, code }]);
      else if (/<(?:\w+:)?module\b/.test(code)) out.macros([{ name: tags(code, "module")[0]?.["name"] ?? name, code: unescape(code.replace(/<[^>]*>/g, "")) }]);
    } else if (/\.rels$/i.test(p)) {
      for (const r of tags(await xml(f), "Relationship")) {
        if (!/^external$/i.test(r["TargetMode"] ?? "")) continue;
        const target = r["Target"] ?? "", type = (r["Type"] ?? "").replace(/^.*\//, "");
        if (type === "hyperlink") out.link(target);
        else if (/^(attachedTemplate|frame|subDocument)$/i.test(type)) out.add("template", true, target.slice(0, 120));
        else if (/^image$/i.test(type)) out.add("remote-image", false, target.slice(0, 120));
        else if (/^externalLink/i.test(type)) out.add("linked-file", false, target.slice(0, 120));
        else out.add("remote-object", true, target.slice(0, 120));
      }
    } else if (/^docProps\/core\.xml$/i.test(p)) {
      const x = await xml(f);
      out.tell("title", inner(x, "title")); out.tell("author", inner(x, "creator")); out.tell("editor", inner(x, "lastModifiedBy"));
      out.time("created", inner(x, "created")); out.time("changed", inner(x, "modified"));
    } else if (/^docProps\/app\.xml$/i.test(p)) {
      const x = await xml(f);
      out.tell("company", inner(x, "Company")); out.tell("manager", inner(x, "Manager")); out.tell("program", inner(x, "Application"));
    } else if (/^word\/(document|header\d*|footer\d*|footnotes|endnotes|comments\w*)\.xml$/i.test(p)) {
      const x = await xml(f), fields = [...x.matchAll(/<(?:\w+:)?instrText[^>]*>([^<]*)</g)].map((m) => m[1]!).join("") + tags(x, "fldSimple").map((a) => ` ${a["instr"] ?? ""}`).join("");
      if (/\bDDE(AUTO)?\b/i.test(unescape(fields))) out.add("dde", true);
      for (const m of unescape(fields).matchAll(/HYPERLINK\s+"([^"]+)"/g)) out.link(m[1]!);
      if (turnedOn(x, "vanish")) out.add("hidden-text", false);
      if (/<w:(ins|del|moveFrom|moveTo)\s/.test(x)) out.add("changes", false);
      if (/^word\/comments\.xml$/i.test(p) && tags(x, "comment").length) out.add("comments", false, String(tags(x, "comment").length));
    } else if (/^xl\/workbook\.xml$/i.test(p)) {
      for (const s of tags(await xml(f), "sheet")) if (/hidden/i.test(s["state"] ?? "")) out.add("hidden-sheet", false, s["name"] ?? "");
    } else if (/^xl\/externalLinks\/[^/]+\.xml$/i.test(p)) { if (tags(await xml(f), "ddeLink").length) out.add("dde", true); }
    else if (/^(xl|ppt)\/(comments|threadedComments)[^/]*(\/[^/]+)?\.xml$/i.test(p)) out.add("comments", false);
    else if (/^ppt\/slides\/slide\d+\.xml$/i.test(p)) { if (/^(0|false)$/.test(tags((await xml(f)).slice(0, 3000), "sld")[0]?.["show"] ?? "")) out.add("hidden-slide", false, /\d+/.exec(p)![0]); }
    else if (/^ppt\/notesSlides\/[^/]+\.xml$/i.test(p)) { if (/<a:t>[^<]*\p{L}{2}/u.test(await xml(f))) out.add("notes", false); }
    else if (kind === "OpenDocument" && p === "meta.xml") {
      const x = await xml(f);
      out.tell("title", inner(x, "title")); out.tell("author", inner(x, "initial-creator") ?? inner(x, "creator")); out.tell("editor", inner(x, "creator")); out.tell("program", inner(x, "generator"));
      out.time("created", inner(x, "creation-date")); out.time("changed", inner(x, "date"));
      if (tags(x, "template").some((a) => /^(https?|ftp|\/\/|\\\\)/i.test(a["href"] ?? ""))) out.add("template", true);
    } else if (kind === "OpenDocument" && (p === "content.xml" || p === "styles.xml")) {
      const x = await xml(f);
      if (/<text:tracked-changes/.test(x)) out.add("changes", false);
      if (/<office:annotation[ >]/.test(x)) out.add("comments", false);
      if (/<(text:hidden-text|text:hidden-paragraph)|text:display="none"/.test(x)) out.add("hidden-text", false);
      if (/<(text:dde-connection|table:dde-link|office:dde-source)/.test(x)) out.add("dde", true);
      if (/ table:display="false"/.test(x)) out.add("hidden-sheet", false);
      if (/ presentation:visibility="hidden"/.test(x)) out.add("hidden-slide", false);
      if (/<script:event-listener/.test(x)) out.add("auto-macro", true);
      for (const a of tags(x, "a")) out.link(a["href"] ?? "");
      for (const a of tags(x, "image")) if (/^https?:/i.test(a["href"] ?? "")) out.add("remote-image", false, a["href"]!.slice(0, 120));
      for (const a of [...tags(x, "object"), ...tags(x, "object-ole"), ...tags(x, "plugin"), ...tags(x, "section-source")]) if (/^(https?|ftp|file):/i.test(a["href"] ?? "")) out.add("remote-object", true, a["href"]!.slice(0, 120));
    } else if (kind === "OpenDocument" && p === "META-INF/manifest.xml") { if (/<(?:\w+:)?encryption-data/.test(await xml(f))) out.add("encrypted", false); }
  }
  if (files.some((f) => f.encrypted)) out.add("encrypted", false);
  return out.report;
}

// ---------- Office before 2007 ----------
function oldOffice(b: Bytes): DocReport {
  const files = oleFiles(b), find = (re: RegExp): OleFile | undefined => files.find((f) => re.test(f.path));
  if (find(/^EncryptedPackage$/)) { const out = new Builder("Office"); out.add("encrypted", false); return out.report; }
  const word = find(/^WordDocument$/), book = find(/^(Workbook|Book)$/);
  const out = new Builder(word ? "Word" : book ? "Excel" : find(/^PowerPoint Document$/) ? "PowerPoint" : find(/^__properties_version1\.0$/) ? "Outlook" : "Office");
  if (find(/(^|\/)VBA\/dir$/i)) { let list: DocReport["macros"] = []; try { list = macrosIn(files); } catch { /* there, but unreadable */ } if (list.length) out.macros(list); else out.add("macro", true); }
  for (const f of files) {
    if (/(^|\/)\u0001Ole10Native$/.test(f.path)) { // a file packed into the document: size | flags | label | name
      const data = f.read(), label = new TextDecoder("windows-1252").decode(data.slice(6, 266)).split("\0")[0]!;
      out.add("embedded", true, label.replace(/[^\p{L}\p{N} ._()-]/gu, "").slice(0, 80));
    } else if (/(^|\/)(ObjectPool|MBD[0-9A-F]+)\//.test(f.path)) out.add("embedded", false);
  }
  if (word) {
    const fib = word.read();
    if (fib[11]! & 1) out.add("encrypted", false);
    const text = new TextDecoder("windows-1252").decode(fib.slice(512)) + new TextDecoder("utf-16le").decode(fib.slice(512));
    if (/\u0013\s*DDE(AUTO)?\b/i.test(text)) out.add("dde", true);
    for (const m of text.matchAll(/HYPERLINK\s+"([^"\u0000-\u001f]+)"/g)) out.link(m[1]!);
  }
  if (book) {
    const d = book.read(), v = new DataView(d.buffer, d.byteOffset, d.length);
    for (let at = 0; at + 4 <= d.length;) {
      const id = v.getUint16(at, true), length = v.getUint16(at + 2, true), p = at + 4;
      if (id === 0x2f) { out.add("encrypted", false); break; }
      if (id === 0x85 && length > 8 && p + length <= d.length) { // a sheet: offset | state | type | name
        const wide = d[p + 7]! & 1, name = new TextDecoder(wide ? "utf-16le" : "windows-1252").decode(d.slice(p + 8, p + 8 + d[p + 6]! * (wide ? 2 : 1)));
        if (d[p + 5] === 1) out.add("old-macro", true, name);
        if (d[p + 4]! & 3) out.add("hidden-sheet", false, name);
      }
      if (id === 0x0a) break; // the end of the part that lists the sheets
      at = p + length;
    }
  }
  for (const [path, keys] of [["\u0005SummaryInformation", { 2: "title", 4: "author", 8: "editor", 12: "created", 13: "changed", 18: "program" }], ["\u0005DocumentSummaryInformation", { 14: "manager", 15: "company" }]] as const) {
    const f = files.find((x) => x.path === path);
    if (!f) continue;
    const values = oleProperties(f.read());
    for (const [id, key] of Object.entries(keys)) out.tell(key, values.get(Number(id)));
  }
  return out.report;
}

// ---------- RTF ----------
function rtf(b: Bytes): DocReport {
  const out = new Builder("RTF"), s = new TextDecoder("windows-1252").decode(b), plain = s.replace(/\\u(-?\d+) ?\??/g, (_, n: string) => String.fromCharCode((Number(n) + 65_536) % 65_536)).replace(/\\'([0-9a-f]{2})/gi, (_, h: string) => new TextDecoder("windows-1254").decode(Uint8Array.of(parseInt(h, 16))));
  if (/\\objdata\b|\\objemb\b|\\objocx\b/.test(s)) out.add("embedded", true);
  if (/\\objautlink\b|\\objlink\b|\\objupdate\b/.test(s)) out.add("remote-object", true);
  const template = /\{\\\*\\template\s+([^}]*)\}/.exec(plain);
  if (template && /^(https?:|\\\\|ftp:)/i.test(template[1]!.trim())) out.add("template", true, template[1]!.trim().slice(0, 120));
  for (const m of plain.matchAll(/\\fldinst\b([^{}]*(?:\{[^{}]*\}[^{}]*)*)/g)) {
    const field = m[1]!.replace(/[{}]|\\[a-z]+-?\d* ?/g, "");
    if (/\bDDE(AUTO)?\b/i.test(field)) out.add("dde", true);
    if (/\bINCLUDE(TEXT|PICTURE)\b\s+"?(https?:|\\\\)/i.test(field)) out.add("remote-object", true);
    const link = /HYPERLINK\s+"([^"]+)"/.exec(field);
    if (link) out.link(link[1]!);
  }
  if (/\\v(?![a-z0-9])/.test(s)) out.add("hidden-text", false);
  if (/\\(revised|deleted)\b/.test(s)) out.add("changes", false);
  if (/\\\*\\annotation\b/.test(s)) out.add("comments", false);
  for (const [key, word] of [["title", "title"], ["author", "author"], ["editor", "operator"], ["company", "company"], ["manager", "manager"]] as const) out.tell(key, new RegExp(`\\{(?:\\\\\\*)?\\\\${word} ([^{}]*)\\}`).exec(plain)?.[1]);
  return out.report;
}

// ---------- PDF ----------
const ESCAPES: Record<string, string> = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f" };
function pdfText(raw: string): string {
  if (raw.startsWith("\u00fe\u00ff")) return new TextDecoder("utf-16be").decode(Uint8Array.from(raw.slice(2), (c) => c.charCodeAt(0)));
  if (raw.startsWith("\u00ef\u00bb\u00bf")) return new TextDecoder().decode(Uint8Array.from(raw.slice(3), (c) => c.charCodeAt(0)));
  return raw;
}
type Token = { name: string } | { text: string } | { word: string };
/** Names, strings and words of PDF source, one after another. */
function* pdfTokens(s: string): Generator<Token> {
  const plain = /[^\s()<>[\]{}/%]+/y;
  for (let i = 0; i < s.length;) {
    const c = s[i]!;
    if (c === "%") { const end = s.slice(i, i + 5000).search(/[\r\n]/); i = end < 0 ? i + 5000 : i + end; }
    else if (c === "(") {
      let depth = 1, out = "";
      for (i++; i < s.length && depth; i++) {
        const x = s[i]!;
        if (x === "\\") {
          const octal = /^[0-7]{1,3}/.exec(s.slice(i + 1, i + 4));
          if (octal) { out += String.fromCharCode(parseInt(octal[0], 8) & 255); i += octal[0].length; }
          else { const next = s[++i] ?? ""; if (next === "\r" && s[i + 1] === "\n") i++; else if (next !== "\n" && next !== "\r") out += ESCAPES[next] ?? next; }
        } else { if (x === "(") depth++; if (x === ")") depth--; if (depth) out += x; }
      }
      yield { text: pdfText(out) };
    } else if ((c === "<" || c === ">") && s[i + 1] === c) {
      yield { word: c + c };
      i += 2;
    } else if (c === "<") {
      const end = s.indexOf(">", i), hex = s.slice(i + 1, end < 0 ? s.length : end).replace(/\s/g, "");
      if (/^[0-9a-f]*$/i.test(hex)) yield { text: pdfText((hex.length % 2 ? `${hex}0` : hex).replace(/../g, (h) => String.fromCharCode(parseInt(h, 16)))) };
      i = end < 0 ? s.length : end + 1;
    } else if (c === "/") {
      plain.lastIndex = i + 1;
      const name = plain.exec(s)?.[0] ?? "";
      yield { name: name.replace(/#([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16))) };
      i += 1 + name.length;
    } else {
      plain.lastIndex = i;
      const word = plain.exec(s)?.[0];
      if (word) { yield { word }; i += word.length; } else { if ("[]".includes(c)) yield { word: c }; i++; }
    }
  }
}
function pdfTime(s: string): Date | undefined {
  const m = /^(?:D:)?(\d{4})(\d\d)?(\d\d)?(\d\d)?(\d\d)?(\d\d)?(?:(Z)|([+-])(\d\d)'?(\d\d)?)?/.exec(s);
  if (!m) return undefined;
  const shift = m[8] ? (m[8] === "-" ? -1 : 1) * (Number(m[9]) * 60 + Number(m[10] ?? 0)) : 0;
  return new Date(Date.UTC(Number(m[1]), Number(m[2] ?? 1) - 1, Number(m[3] ?? 1), Number(m[4] ?? 0), Number(m[5] ?? 0) - shift, Number(m[6] ?? 0)));
}
async function pdf(b: Bytes): Promise<DocReport> {
  const out = new Builder("PDF"), decode = (x: Uint8Array): string => { let s = ""; for (let i = 0; i < x.length; i += 32_768) s += String.fromCharCode(...x.subarray(i, i + 32_768)); return s; };
  const s = decode(b), parts: string[] = [];
  let at = 0, budget = 200 * 1024 * 1024, metadata = "";
  // streams hold pictures and page contents; only those that hold objects, or the metadata, are read
  for (const re = /stream(\r\n|\n|\r)/g; ;) {
    re.lastIndex = at;
    const m = re.exec(s);
    if (!m) break;
    if (s.slice(m.index - 3, m.index) === "end") { parts.push(s.slice(at, re.lastIndex)); at = re.lastIndex; continue; }
    const before = s.slice(at, m.index), start = re.lastIndex, found = s.indexOf("endstream", start), end = found < 0 ? s.length : found;
    parts.push(before);
    const dict = before.slice(before.lastIndexOf(" obj") + 1).replace(/#([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
    if (/\/ObjStm\b|\/Type\s*\/Metadata\b/.test(dict)) {
      let data = b.slice(start, end);
      if (/\/(FlateDecode|Fl)\b/.test(dict)) try { data = await inflate(data, "deflate", budget, true); } catch { data = new Uint8Array(0); }
      budget = Math.max(0, budget - data.length);
      if (/\/ObjStm\b/.test(dict)) parts.push(`\n${decode(data)}\n`);
      else if (!metadata) metadata = new TextDecoder().decode(data);
    }
    at = end + 9;
  }
  parts.push(s.slice(at));

  const seen = new Set<string>();
  const open: Map<string, string>[] = [new Map()];
  let last = "", files = 0;
  for (const token of pdfTokens(parts.join("\n"))) {
    if ("name" in token) {
      seen.add(token.name);
      if (last === "S" || last === "Subtype" || last === "Type") seen.add(`${last}/${token.name}`);
      last = token.name;
      continue;
    }
    if ("text" in token) {
      if (last === "URI") out.link(token.text);
      if (last === "UF" || last === "F") { files++; seen.add(`file/${token.text}`); }
      open.at(-1)!.set(last, token.text);
    } else if (token.word === "<<") open.push(new Map());
    else if (token.word === ">>" && open.length > 1) {
      const d = open.pop()!, get = (k: string): string | undefined => d.get(k);
      if (["Producer", "Creator", "Author"].some((k) => d.has(k)) || (d.has("Title") && d.has("CreationDate"))) { // the document's own description
        out.tell("title", get("Title")); out.tell("author", get("Author")); out.tell("program", get("Creator") ?? get("Producer"));
        out.tell("created", pdfTime(get("CreationDate") ?? "")); out.tell("changed", pdfTime(get("ModDate") ?? ""));
      }
    }
    last = "";
  }
  if (seen.has("JavaScript") || seen.has("JS")) out.add("script", true);
  if (seen.has("S/Launch")) out.add("launch", true);
  if (seen.has("EmbeddedFile") || seen.has("EmbeddedFiles")) out.add("embedded", false, files ? [...seen].filter((x) => x.startsWith("file/")).map((x) => x.slice(5)).slice(0, 5).join(", ") : "");
  if (seen.has("S/SubmitForm") || seen.has("S/ImportData")) out.add("sends", false);
  if (seen.has("S/GoToR") || seen.has("S/GoToE")) out.add("linked-file", false);
  if (seen.has("RichMedia") || seen.has("Subtype/Movie") || seen.has("Subtype/Sound") || seen.has("Subtype/3D")) out.add("media", false);
  if (seen.has("Subtype/Redact")) out.add("redaction", true);
  if (seen.has("Subtype/Text") || seen.has("Subtype/FreeText") || seen.has("Subtype/Popup")) out.add("comments", false);
  if (seen.has("Encrypt")) {
    out.add("encrypted", false);
    out.report.about = []; // its texts are encrypted too
    out.report.links = [];
    out.report.findings = out.report.findings.map(({ code, bad }) => ({ code, bad }));
  }
  if ((s.match(/%%EOF/g)?.length ?? 0) > (seen.has("Linearized") ? 2 : 1)) out.add("older", false);
  if (metadata) {
    out.tell("author", /<dc:creator>[\s\S]*?<rdf:li[^>]*>([^<]*)</.exec(metadata)?.[1]);
    out.tell("title", /<dc:title>[\s\S]*?<rdf:li[^>]*>([^<]*)</.exec(metadata)?.[1]);
    out.tell("program", inner(metadata, "CreatorTool"));
    out.time("created", inner(metadata, "CreateDate"));
    out.time("changed", inner(metadata, "ModifyDate"));
  }
  return out.report;
}

export const MAX_DOC = 150 * 1024 * 1024;
export async function inspectDocument(b: Bytes): Promise<DocReport> {
  if (b.length > MAX_DOC) throw new Error("documents can have up to 150 MB");
  if (isZip(b)) return office(b);
  if (isOle(b)) return oldOffice(b);
  const head = new TextDecoder("windows-1252").decode(b.slice(0, 1024));
  if (/^\s*\{\\rt/.test(head)) return rtf(b);
  if (head.includes("%PDF-")) return pdf(b);
  throw new Error("this kind of file is not supported");
}
