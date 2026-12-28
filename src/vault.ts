// Opens KeePass vaults (.kdbx, versions 3 and 4) for reading. Nothing is ever written back.
//
//   header    signature | version | fields: cipher, seeds, key derivation, compression
//   version 3 AES-CBC over: 32 known bytes | blocks with SHA-256 | (gzip) XML
//   version 4 SHA-256 and HMAC of the header | blocks with HMAC-SHA-256 | AES-CBC or ChaCha20 over (gzip) inner header, XML
// Passwords in the XML are hidden once more with a stream cipher that runs through the whole document.
import { concat, fromBase64, toHex } from "./bytes.ts";
import { checkCost, deriveArgon2 } from "./kdf.ts";
import { streamCipher } from "./streams.ts";

type Bytes = Uint8Array<ArrayBuffer>;
export interface VaultEntry {
  title: string; user: string; password: string; url: string; notes: string;
  /** Names of the groups above it. */
  path: string[];
  fields: { name: string; value: string; secret: boolean }[];
  files: { name: string; data: Bytes }[];
  /** An otpauth:// link, if it has two-step codes. */
  otp: string | null;
  expired: boolean;
  binned: boolean;
  /** Since when it has this password, as far as its history goes back; null if unknown. */
  since: number | null;
  /** The password is only a reference to another entry. */
  linked: boolean;
}
export interface Vault { name: string; version: string; entries: VaultEntry[] }

const enc = new TextEncoder();
const damaged = (): Error => new Error("the vault is damaged");
const wrong = (): Error => new Error("wrong password or key file, or the vault is damaged");
const sha = async (kind: "SHA-256" | "SHA-512", ...parts: Uint8Array[]): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest(kind, concat(...parts)));
const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.reduce((d, x, i) => d | (x ^ b[i]!), 0) === 0;
const CIPHERS: Record<string, "aes" | "chacha20" | "twofish"> = { "31c1f2e6bf714350be5805216afc5aff": "aes", d6038a2b8b6f4cb5a524339a31dbb59a: "chacha20", ad68f29f576f4bb9a36ad47af965346c: "twofish" };
const KDFS: Record<string, "aes" | "argon2d" | "argon2id"> = { c9d9f39a628a4460bf740d08c18a4fea: "aes", "7c02bb8279a74ac0927d114a00648238": "aes", ef636ddf8c29444b91f7a9a403e30a0c: "argon2d", "9e298b1956db4773b23dfc3ec6f0a1e6": "argon2id" };
const MAX_XML = 200 * 1024 * 1024;

class Reader {
  at = 0;
  readonly b: Bytes;
  private readonly v: DataView;
  constructor(b: Bytes) { this.b = b; this.v = new DataView(b.buffer, b.byteOffset, b.length); }
  take(n: number): Bytes { if (n < 0 || this.at + n > this.b.length) throw damaged(); return this.b.slice(this.at, this.at += n); }
  u8(): number { return this.take(1)[0]!; }
  u16(): number { this.take(2); return this.v.getUint16(this.at - 2, true); }
  u32(): number { this.take(4); return this.v.getUint32(this.at - 4, true); }
}
const numberOf = (b: Uint8Array | undefined): number => { let n = 0; for (let i = (b?.length ?? 0) - 1; i >= 0; i--) n = n * 256 + b![i]!; return n; };
const number64 = (n: number): Bytes => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(n), true); return out; };

export const isVault = (b: Uint8Array): boolean => [3, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5].every((x, i) => b[i] === x);

// ---------- keys ----------
/** The 32 bytes that a key file stands for. */
export async function keyFileKey(file: Bytes): Promise<Bytes> {
  if (file.length === 32) return file;
  const text = new TextDecoder().decode(file.subarray(0, 100_000)), trimmed = text.trim();
  if (/^[0-9a-f]{64}$/i.test(trimmed) && file.length === 64) return unhex(trimmed);
  if (/<KeyFile[\s>]/.test(text)) {
    const data = /<Data(?:\s+Hash="([0-9A-Fa-f]+)")?[^>]*>([^<]*)<\/Data>/.exec(text), version = /<Version>\s*([\d.]+)/.exec(text)?.[1] ?? "";
    if (data) {
      const body = data[2]!.replace(/\s+/g, "");
      try {
        const key = version.startsWith("2") ? unhex(body) : fromBase64(body);
        if (key.length !== 32) throw damaged();
        if (version.startsWith("2") && data[1] && !toHex(await sha("SHA-256", key)).startsWith(data[1].toLowerCase())) throw damaged();
        return key;
      } catch { throw new Error("the key file is damaged"); }
    }
  }
  return sha("SHA-256", file);
}
const unhex = (s: string): Bytes => { if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw damaged(); return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16)); };

/** AES applied to its own result again and again. A chain (CBC) over zeros does just that, at the speed of the browser. */
async function aesRounds(data: Bytes, seed: Bytes, rounds: number): Promise<Bytes> {
  const key = await crypto.subtle.importKey("raw", seed, "AES-CBC", false, ["encrypt"]), STEP = 500_000;
  const half = async (start: Bytes): Promise<Bytes> => {
    let x = start;
    const zeros = new Uint8Array(16 * STEP);
    for (let left = rounds; left > 0; left -= STEP) {
      const n = Math.min(left, STEP);
      const out = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: x }, key, zeros.subarray(0, 16 * n)));
      x = out.slice(16 * (n - 1), 16 * n);
    }
    return x;
  };
  const [a, b] = await Promise.all([half(data.slice(0, 16)), half(data.slice(16))]);
  return sha("SHA-256", a!, b!);
}

function dictionary(b: Bytes): Map<string, Bytes> {
  const r = new Reader(b), out = new Map<string, Bytes>();
  if (r.u16() >> 8 !== 1) throw damaged();
  for (let type = r.u8(); type !== 0; type = r.u8()) { const name = new TextDecoder().decode(r.take(r.u32())); out.set(name, r.take(r.u32())); }
  return out;
}

async function transform(composite: Bytes, fields: Map<number, Bytes>, version: number): Promise<Bytes> {
  let kind: string | undefined = "aes", seed = fields.get(5), rounds = numberOf(fields.get(6)), settings = new Map<string, Bytes>();
  if (version >= 4) {
    settings = dictionary(fields.get(11) ?? new Uint8Array(0));
    kind = KDFS[toHex(settings.get("$UUID") ?? new Uint8Array(0))];
    seed = settings.get("S");
    rounds = numberOf(settings.get("R"));
  }
  if (!seed || !kind) throw new Error("the vault uses a method that FrostKey does not know");
  if (kind === "aes") {
    if (seed.length !== 32 || rounds < 1 || rounds > 500_000_000) throw damaged();
    return aesRounds(composite, seed, rounds);
  }
  const m = Math.floor(numberOf(settings.get("M")) / 1024), t = numberOf(settings.get("I")), p = numberOf(settings.get("P"));
  if (numberOf(settings.get("V")) !== 0x13 || settings.get("K")?.length || settings.get("A")?.length) throw new Error("the vault uses a method that FrostKey does not know");
  if (m < 8 * p || m > 1_048_576 || t < 1 || t > 10_000 || p < 1 || p > 64 || seed.length < 8) throw new Error("the vault asks for more memory than a browser has");
  await checkCost({ id: "argon2id", m, t, p });
  return new Uint8Array(await deriveArgon2(composite, seed, { m, t, p }, kind === "argon2d" ? "argon2d" : "argon2id"));
}

// ---------- the layers ----------
async function unzip(data: Bytes): Promise<Bytes> {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream("gzip")).getReader(), parts: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    let step: ReadableStreamReadResult<Uint8Array>;
    try { step = await reader.read(); } catch { throw damaged(); }
    if (step.done) return concat(...parts);
    if ((size += step.value.length) > MAX_XML) throw damaged();
    parts.push(step.value);
  }
}
async function decrypt(cipher: string, key: Bytes, iv: Bytes, data: Bytes): Promise<Bytes> {
  if (cipher === "chacha20") return streamCipher("chacha20", key, iv)(data);
  const aes = await crypto.subtle.importKey("raw", key, "AES-CBC", false, ["decrypt"]);
  try { return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv }, aes, data)); } catch { throw wrong(); }
}
async function hmacOf(key: Bytes, index: Bytes, ...parts: Uint8Array[]): Promise<Bytes> {
  const k = await crypto.subtle.importKey("raw", await sha("SHA-512", index, key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, concat(...parts)));
}

export async function openVault(file: Bytes, password: string, keyFile: Bytes | null = null): Promise<Vault> {
  if (!isVault(file)) throw new Error(file[0] === 3 && file[1] === 0xd9 && file[4] === 0x65 ? "this vault is from KeePass 1; save it as .kdbx first" : "this is not a KeePass vault (.kdbx)");
  if (!password && !keyFile) throw new Error("password is required");
  const r = new Reader(file);
  r.take(8);
  const minor = r.u16(), version = r.u16();
  if (version !== 3 && version !== 4) throw new Error("the vault uses a method that FrostKey does not know");
  const fields = new Map<number, Bytes>();
  for (let id = r.u8(); ; id = r.u8()) { const data = r.take(version >= 4 ? r.u32() : r.u16()); if (id === 0) break; fields.set(id, data); }
  const header = file.slice(0, r.at), field = (id: number, length?: number): Bytes => { const f = fields.get(id); if (!f || (length && f.length !== length)) throw damaged(); return f; };
  const cipher = CIPHERS[toHex(field(2, 16))], seed = field(4, 32), iv = field(7), packed = numberOf(fields.get(3)) === 1;
  if (!cipher || cipher === "twofish") throw new Error("the vault uses a method that FrostKey does not know");
  if (iv.length !== (cipher === "aes" ? 16 : 12)) throw damaged();

  const parts = [...(password ? [await sha("SHA-256", enc.encode(password))] : []), ...(keyFile ? [await keyFileKey(keyFile)] : [])];
  const secret = await transform(await sha("SHA-256", ...parts), fields, version), key = await sha("SHA-256", seed, secret);
  let plain: Bytes, inner: { kind: number; key: Bytes }, attached: Bytes[] = [];
  if (version === 4) {
    const mac = await sha("SHA-512", seed, secret, Uint8Array.of(1)), hash = r.take(32), headerMac = r.take(32);
    if (!same(hash, await sha("SHA-256", header))) throw damaged();
    if (!same(headerMac, await hmacOf(mac, new Uint8Array(8).fill(255), header))) throw wrong();
    const blocks: Bytes[] = [];
    for (let i = 0; ; i++) {
      const tag = r.take(32), size = r.take(4), data = r.take(numberOf(size));
      if (!same(tag, await hmacOf(mac, number64(i), number64(i), size, data))) throw damaged();
      if (!data.length) break;
      blocks.push(data);
    }
    plain = await decrypt(cipher, key, iv, concat(...blocks));
    if (packed) plain = await unzip(plain);
    const h = new Reader(plain), found = new Map<number, Bytes>();
    for (let id = h.u8(); ; id = h.u8()) { const data = h.take(h.u32()); if (id === 0) break; if (id === 3) attached.push(data.slice(1)); else found.set(id, data); }
    inner = { kind: numberOf(found.get(1)), key: found.get(2) ?? new Uint8Array(0) };
    plain = plain.slice(h.at);
  } else {
    const whole = await decrypt(cipher, key, iv, r.take(file.length - r.at));
    if (!same(whole.subarray(0, 32), field(9, 32))) throw wrong();
    const b = new Reader(whole), blocks: Bytes[] = [];
    b.take(32);
    for (;;) {
      b.u32();
      const hash = b.take(32), data = b.take(b.u32());
      if (!data.length) break;
      if (!same(hash, await sha("SHA-256", data))) throw damaged();
      blocks.push(data);
    }
    plain = concat(...blocks);
    if (packed) plain = await unzip(plain);
    inner = { kind: numberOf(fields.get(10)), key: field(8) };
  }
  const { name, entries } = await readXml(new TextDecoder().decode(plain), inner, attached, version);
  return { name, version: `${version}.${minor}`, entries };
}

// ---------- XML ----------
interface Node { name: string; attributes: string; text: string; children: Node[] }
const ENTITIES: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
const plainText = (s: string): string => s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|(\w+));/gi, (all, hex: string, dec: string, name: string) => {
  const code = hex ? parseInt(hex, 16) : dec ? Number(dec) : -1;
  return code >= 0 ? (code <= 0x10ffff ? String.fromCodePoint(code) : all) : ENTITIES[name] ?? all;
});
/** Just what these files need: elements, attributes, text. No document types, so nothing can refer to anything else. */
export function parseXml(s: string): Node {
  const root: Node = { name: "", attributes: "", text: "", children: [] }, open = [root];
  for (let at = 0; at < s.length;) {
    const next = s.indexOf("<", at), here = open.at(-1)!;
    if (next < 0) break;
    if (next > at) here.text += plainText(s.slice(at, next));
    if (s.startsWith("<!--", next)) { const end = s.indexOf("-->", next); if (end < 0) throw damaged(); at = end + 3; continue; }
    if (s.startsWith("<![CDATA[", next)) { const end = s.indexOf("]]>", next); if (end < 0) throw damaged(); here.text += s.slice(next + 9, end); at = end + 3; continue; }
    const end = s.indexOf(">", next);
    if (end < 0) throw damaged();
    const tag = s.slice(next + 1, end);
    at = end + 1;
    if (tag[0] === "?") continue;
    if (tag[0] === "!") throw damaged();
    if (tag[0] === "/") { if (open.length < 2 || open.pop()!.name !== tag.slice(1).trim()) throw damaged(); continue; }
    const name = /^[^\s/]+/.exec(tag)?.[0];
    if (!name) throw damaged();
    const node: Node = { name, attributes: tag.slice(name.length).replace(/\/$/, ""), text: "", children: [] };
    here.children.push(node);
    if (!tag.endsWith("/")) open.push(node);
    if (open.length > 200) throw damaged();
  }
  if (open.length !== 1) throw damaged();
  return root;
}
const child = (n: Node | undefined, name: string): Node | undefined => n?.children.find((c) => c.name === name);
const all = (n: Node | undefined, name: string): Node[] => n?.children.filter((c) => c.name === name) ?? [];
const text = (n: Node | undefined, name: string): string => child(n, name)?.text ?? "";
const isOn = (n: Node | undefined, attribute: string): boolean => new RegExp(`${attribute}\\s*=\\s*["']true["']`, "i").test(n?.attributes ?? "");
const YEAR_ONE = 62_135_596_800; // seconds from year 1 to 1970
function timeOf(s: string, version: number): number {
  if (version < 4 || /^\d{4}-/.test(s)) return Date.parse(s);
  try { const b = fromBase64(s.trim()); return (Number(new DataView(b.buffer).getBigInt64(0, true)) - YEAR_ONE) * 1000; } catch { return NaN; }
}

async function readXml(source: string, inner: { kind: number; key: Bytes }, attached: Bytes[], version: number): Promise<Pick<Vault, "name" | "entries">> {
  const file = child(parseXml(source), "KeePassFile"), meta = child(file, "Meta"), top = child(child(file, "Root"), "Group");
  if (!top) throw damaged();
  // ----- hidden values, in the order of the document -----
  const long = inner.kind === 3 ? await sha("SHA-512", inner.key) : null;
  const reveal = long ? streamCipher("chacha20", long.subarray(0, 32), long.subarray(32, 44))
    : inner.kind === 2 ? streamCipher("salsa20", await sha("SHA-256", inner.key), Uint8Array.of(0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a)) : null;
  const hidden = new Map<Node, Bytes>();
  const walk = (n: Node): void => {
    if (isOn(n, "Protected") && n.name !== "MemoryProtection") {
      if (!reveal) throw new Error("the vault uses a method that FrostKey does not know");
      try { hidden.set(n, reveal(fromBase64(n.text.trim()))); } catch { throw damaged(); }
    }
    n.children.forEach(walk);
  };
  walk(file!);
  // ----- attached files -----
  const files = new Map<string, Bytes>(attached.map((data, i) => [String(i), data]));
  for (const b of all(child(meta, "Binaries"), "Binary")) {
    const id = /\bID\s*=\s*["'](\d+)["']/.exec(b.attributes)?.[1];
    if (id === undefined) continue;
    let data = hidden.get(b);
    try { data ??= fromBase64(b.text.trim()); if (isOn(b, "Compressed")) data = await unzip(data); files.set(id, data); } catch { /* that file is lost, the rest is not */ }
  }
  const bin = /true/i.test(text(meta, "RecycleBinEnabled")) ? text(meta, "RecycleBinUUID") : "";

  const entries: VaultEntry[] = [];
  const passwordOf = (n: Node): string => { const v = child(all(n, "String").find((s) => text(s, "Key") === "Password"), "Value"), data = v && hidden.get(v); return data ? new TextDecoder().decode(data) : v?.text ?? ""; };
  const changedAt = (n: Node): number => timeOf(text(child(n, "Times"), "LastModificationTime"), version);
  /** Goes back through the history for as long as the password stays the same. */
  const sinceWhen = (n: Node): number | null => {
    const now = passwordOf(n);
    let since = changedAt(n);
    for (const old of all(child(n, "History"), "Entry").reverse()) { if (passwordOf(old) !== now) break; since = Math.min(since, changedAt(old)); }
    return Number.isNaN(since) ? null : since;
  };
  const read = (n: Node, path: string[], binned: boolean): void => {
    const values = all(n, "String").map((s) => { const v = child(s, "Value"), data = v && hidden.get(v); return { name: text(s, "Key"), value: data ? new TextDecoder().decode(data) : v?.text ?? "", secret: !!data || isOn(v, "ProtectInMemory") }; });
    const get = (name: string): string => values.find((v) => v.name === name)?.value ?? "", times = child(n, "Times");
    entries.push({
      title: get("Title"), user: get("UserName"), password: get("Password"), url: get("URL"), notes: get("Notes"), path, binned, since: sinceWhen(n), linked: /\{REF:/i.test(get("Password")),
      fields: values.filter((v) => !["Title", "UserName", "Password", "URL", "Notes"].includes(v.name) && v.value),
      files: all(n, "Binary").flatMap((b) => { const v = child(b, "Value"), data = files.get(/\bRef\s*=\s*["'](\d+)["']/.exec(v?.attributes ?? "")?.[1] ?? ""); return data ? [{ name: text(b, "Key"), data }] : []; }),
      otp: otpOf(get, get("Title")), expired: /true/i.test(text(times, "Expires")) && timeOf(text(times, "ExpiryTime"), version) < Date.now(),
    });
  };
  const group = (n: Node, path: string[], binned: boolean): void => {
    const gone = binned || (bin !== "" && text(n, "UUID") === bin && !/^A+=*$/.test(bin));
    for (const e of all(n, "Entry")) read(e, path, gone);
    for (const g of all(n, "Group")) group(g, [...path, text(g, "Name")], gone);
  };
  group(top, [], false);
  // {REF:P@I:…} points to a field of another entry
  const ids = new Map(entries.map((e, i) => [i, e])), uuids: string[] = [];
  const collect = (n: Node): void => { for (const e of all(n, "Entry")) uuids.push(safeHex(text(e, "UUID"))); all(n, "Group").forEach(collect); };
  collect(top);
  const PART = { T: "title", U: "user", P: "password", A: "url", N: "notes" } as const;
  for (const e of entries) for (const key of Object.values(PART)) {
    e[key] = e[key].replace(/\{REF:([TUPAN])@I:([0-9A-F]{32})\}/gi, (whole, part: string, id: string) => ids.get(uuids.indexOf(id.toLowerCase()))?.[PART[part.toUpperCase() as "T"]] ?? whole);
  }
  return { name: text(meta, "DatabaseName"), entries };
}
const safeHex = (s: string): string => { try { return toHex(fromBase64(s.trim())); } catch { return ""; } };

/** Two-step codes, in the ways that KeePass 2, KeePassXC and older plug-ins store them. */
function otpOf(get: (name: string) => string, title: string): string | null {
  const link = get("otp");
  if (/^otpauth:\/\//i.test(link)) return link;
  const make = (secret: string, digits = "", period = "", hash = ""): string => `otpauth://totp/${encodeURIComponent(title || "KeePass")}?secret=${encodeURIComponent(secret.replace(/\s/g, ""))}${digits && digits !== "6" ? `&digits=${digits}` : ""}${period && period !== "30" ? `&period=${period}` : ""}${hash ? `&algorithm=${hash}` : ""}`;
  const secret = get("TimeOtp-Secret-Base32");
  if (secret) return make(secret, get("TimeOtp-Length"), get("TimeOtp-Period"), /SHA-(\d+)/.exec(get("TimeOtp-Algorithm"))?.[0].replace("-", "") ?? "");
  const seed = get("TOTP Seed"), [period = "", digits = ""] = get("TOTP Settings").split(";");
  if (seed) return make(seed, /^\d$/.test(digits) ? digits : "", /^\d+$/.test(period) ? period : "");
  const old = /(?:^|&)key=([^&]+)/.exec(link);
  return old ? make(old[1]!) : null;
}
