// Guesses what a piece of text is, and writes its bytes in the usual encodings.
import { fromBase32 } from "./base32.ts";
import { fromBase64Url, strictBase64Url, toHex } from "./bytes.ts";

export type Encoding = "text" | "base64" | "base32" | "hex" | "url";
export type Tool = "jwt" | "otp" | "key" | "encrypt" | "split" | "sign" | "cert" | "send";
export interface Reading {
  kind: Encoding | "time" | "uuid" | Tool;
  bytes?: Uint8Array<ArrayBuffer>;
  /** Milliseconds since 1970, for a time and for UUIDs that hold one. */
  time?: number;
  /** UUID version, or the hash functions whose output is this long. */
  detail?: string;
}
export const MAX_TEXT = 20_000;

const enc = new TextEncoder();
/** The text that the bytes spell, or null if they are not plain UTF-8 text. */
export function asText(bytes: Uint8Array): string | null {
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    return /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(text) ? null : text;
  } catch { return null; }
}

function fromHex(text: string): Uint8Array<ArrayBuffer> | null {
  const digits = text.replace(/^0x/i, "").replace(/[\s:-]/g, "");
  if (digits.length % 2 || !/^[0-9a-f]*$/i.test(digits)) return null;
  return Uint8Array.from(digits.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}
/** Both alphabets of Base64, with or without padding and line breaks. */
function fromAnyBase64(text: string): Uint8Array<ArrayBuffer> | null {
  const letters = text.replace(/\s/g, "");
  if (/=/.test(letters) && letters.length % 4) return null;
  if (/[+/]/.test(letters) && /[-_]/.test(letters)) return null;
  return strictBase64Url(letters.replace(/={1,2}$/, "").replace(/\+/g, "-").replace(/\//g, "_"));
}

export function decode(text: string, encoding: Encoding): Uint8Array<ArrayBuffer> {
  if (encoding === "text") return enc.encode(text);
  let out: Uint8Array<ArrayBuffer> | null = null;
  const s = text.trim();
  if (encoding === "hex") out = fromHex(s);
  else if (encoding === "base64") out = fromAnyBase64(s);
  else if (encoding === "base32") out = fromBase32(s);
  else try { out = enc.encode(decodeURIComponent(s.replace(/\+/g, " "))); } catch { /* stays null */ }
  if (!out) {
    if (encoding === "url") throw new Error("this is not valid URL encoding");
    throw new Error(`this is not valid ${encoding}`);
  }
  return out;
}
/** URL encoding of any bytes, not only of text. */
export const toUrl = (bytes: Uint8Array): string =>
  [...bytes].map((b) => (/[A-Za-z0-9._~-]/.test(String.fromCharCode(b)) ? String.fromCharCode(b) : `%${b.toString(16).toUpperCase().padStart(2, "0")}`)).join("");

// ---------- times ----------
const YEAR_1990 = 631_152_000, YEAR_2100 = 4_102_444_800;
function readTime(s: string): number | null {
  if (/^\d{9,10}$/.test(s) && Number(s) >= YEAR_1990 && Number(s) < YEAR_2100) return Number(s) * 1000;
  if (/^\d{12,13}$/.test(s) && Number(s) >= YEAR_1990 * 1000 && Number(s) < YEAR_2100 * 1000) return Number(s);
  const m = /^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d)(?:\.\d{1,9})?)?\s?(?:Z|[+-]\d\d:?\d\d)?)?$/i.exec(s);
  if (!m) return null;
  const day = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  if (day.getUTCMonth() !== Number(m[2]) - 1 || day.getUTCDate() !== Number(m[3])) return null; // 31 February
  const time = Date.parse(s.replace(" ", "T").replace(/\s/g, "").replace(/([+-]\d\d)(\d\d)$/, "$1:$2"));
  return Number.isNaN(time) ? null : time;
}

// ---------- the guess ----------
const HASHES: Record<number, string> = { 16: "MD5", 20: "SHA-1", 28: "SHA-224", 32: "SHA-256", 48: "SHA-384", 64: "SHA-512" };
function readUuid(s: string): Reading | null {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return null;
  const bytes = fromHex(s)!, version = bytes[6]! >> 4, out: Reading = { kind: "uuid", bytes, detail: String(version) };
  if (bytes[8]! >> 6 !== 2) return out;
  if (version === 7) out.time = parseInt(toHex(bytes.subarray(0, 6)), 16);
  // versions 1 and 6 count steps of 100 ns since 15 October 1582
  const hex = s.replaceAll("-", "").toLowerCase();
  const steps = version === 1 ? hex.slice(13, 16) + hex.slice(8, 12) + hex.slice(0, 8) : version === 6 ? hex.slice(0, 12) + hex.slice(13, 16) : null;
  if (steps) out.time = Number((BigInt(`0x${steps}`) - 122_192_928_000_000_000n) / 10_000n);
  return out;
}
function readTool(s: string): Tool | null {
  if (/^(https?:\/\/\S+#send=)?FKS1\.[\w-]+$/.test(s)) return "send";
  if (/^otpauth:\/\//i.test(s)) return "otp";
  if (/^FK[12]\./.test(s)) return "encrypt";
  if (/^frostkey-part-/i.test(s)) return "split";
  if (/^untrusted comment:/.test(s) || /^RW[A-Za-z0-9+/]{54}$/.test(s)) return "sign";
  if (/^-----BEGIN (RSA PUBLIC KEY|PUBLIC KEY)-----/.test(s)) return "key";
  if (/^-----BEGIN CERTIFICATE-----/.test(s)) return "cert";
  if (/^[\w-]+\.[\w-]+\.[\w-]*$/.test(s)) {
    try {
      const header = JSON.parse(asText(fromBase64Url(s.split(".")[0]!)) ?? "") as { alg?: unknown } | null;
      if (typeof header?.alg === "string") return "jwt";
    } catch { /* three words with dots */ }
  }
  return null;
}
/** The most likely reading. Plain text is the answer whenever the others are doubtful. */
export function guess(text: string): Reading {
  const s = text.trim(), plain: Reading = { kind: "text", bytes: enc.encode(text) };
  const tool = readTool(s);
  if (tool) return { kind: tool };
  const uuid = readUuid(s);
  if (uuid) return uuid;
  const time = readTime(s);
  if (time !== null) return { kind: "time", time };
  if (/%[0-9a-f]{2}/i.test(s) && !/\s/.test(s)) {
    try { return { kind: "url", bytes: decode(s, "url") }; } catch { /* a stray % */ }
  }
  const readable = (b: Uint8Array): boolean => b.length > 1 && !!asText(b);
  const hex = s.length >= 4 ? fromHex(s) : null;
  if (hex) {
    const digitsOnly = /^[\d\s-]+$/.test(s); // more likely a phone or card number
    const detail = /[\s:-]/.test(s) ? undefined : HASHES[hex.length];
    if (readable(hex) ? !digitsOnly || hex.length >= 10 : detail || /^0x/i.test(s) || (!digitsOnly && hex.length >= 8 && /\d/.test(s))) {
      return { kind: "hex", bytes: hex, ...(detail && !readable(hex) ? { detail } : {}) };
    }
  }
  const word = /^([A-Z]?[a-z]+|[A-Z]+)$/.test(s); // many words happen to be valid Base32 or Base64
  if (/^[A-Z2-7\s-]+=*$/.test(s) && s.length >= (word ? 16 : 8)) {
    const b = fromBase32(s);
    if (b && readable(b)) return { kind: "base32", bytes: b };
  }
  if (s.length >= (word ? 12 : 6) && !/\S\s+\S{1,3}\s/.test(s)) {
    const b = fromAnyBase64(s);
    if (b && readable(b)) return { kind: "base64", bytes: b };
    // bytes that are no text: only when it looks random, or like the start of a known file
    if (b && (fileKind(b) || (s.length >= 20 && /[a-z]/.test(s) && /[A-Z]/.test(s) && /\d/.test(s)))) return { kind: "base64", bytes: b };
  }
  return plain;
}

const FILES: [string, number[]][] = [
  ["PNG", [0x89, 0x50, 0x4e, 0x47]], ["JPEG", [0xff, 0xd8, 0xff]], ["GIF", [0x47, 0x49, 0x46, 0x38]], ["PDF", [0x25, 0x50, 0x44, 0x46]],
  ["ZIP", [0x50, 0x4b, 3, 4]], ["gzip", [0x1f, 0x8b, 8]],
];
/** The file format that the bytes start like, if it is a common one. */
export const fileKind = (bytes: Uint8Array): string | null => FILES.find(([, head]) => head.every((b, i) => bytes[i] === b))?.[0] ?? null;
