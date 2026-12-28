// Recognises what was dropped on the start page, by its first bytes and only then by its name.
import { imageKind } from "./strip.ts";
import { isOle } from "./ole.ts";
import { isVault } from "./vault.ts";
import { fileFormat } from "./files.ts";
import { isAge } from "./age.ts";
import { isZip, zipFiles } from "./zip.ts";

export type Kind = "image" | "picture" | "document" | "vault" | "locked" | "certificate" | "signature" | "private-key" | "program" | "text" | "other";
const starts = (b: Uint8Array, ...bytes: number[]): boolean => bytes.every((x, i) => b[i] === x);
/** Text that a person could read, or null. */
export function plainText(b: Uint8Array): string | null {
  if (b.includes(0) && !starts(b, 0xff, 0xfe) && !starts(b, 0xfe, 0xff)) return null;
  try { return new TextDecoder(starts(b, 0xff, 0xfe) ? "utf-16le" : starts(b, 0xfe, 0xff) ? "utf-16be" : "utf-8", { fatal: true }).decode(b); } catch { return null; }
}
export const isPrivateKey = (text: string): boolean =>
  /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----|^PuTTY-User-Key-File-|^untrusted comment: .*(secret|private) key|AGE-SECRET-KEY-(PQ-)?1/im.test(text);

export function recognise(b: Uint8Array<ArrayBuffer>, name = ""): Kind {
  const ending = /\.([a-z0-9]+)$/i.exec(name)?.[1]!.toLowerCase() ?? "";
  if (isVault(b)) return "vault";
  if (fileFormat(b) || isAge(b)) return "locked";
  if (imageKind(b)) return "image";
  if (/^(ftyp(heic|heix|hevc|mif1|msf1|avif))/.test(String.fromCharCode(...b.subarray(4, 12))) || starts(b, 0x42, 0x4d) || starts(b, 0x49, 0x49, 42, 0) || starts(b, 0x4d, 0x4d, 0, 42)) return "picture";
  if (starts(b, 0x4d, 0x5a) || starts(b, 0x7f, 0x45, 0x4c, 0x46) || starts(b, 0xcf, 0xfa, 0xed, 0xfe) || starts(b, 0xca, 0xfe, 0xba, 0xbe)) return "program";
  if (isOle(b)) return ending === "msi" ? "program" : "document";
  if (isZip(b)) {
    try {
      const paths = zipFiles(b).map((f) => f.path);
      if (paths.some((p) => /^(word|xl|ppt)\//.test(p)) || (paths.includes("META-INF/manifest.xml") && paths.some((p) => /^(content|styles)\.xml$/.test(p)))) return "document";
      if (paths.includes("AndroidManifest.xml") || paths.includes("META-INF/MANIFEST.MF")) return "program";
    } catch { /* a damaged archive */ }
    return "other";
  }
  const head = String.fromCharCode(...b.subarray(0, 1024));
  if (head.includes("%PDF-") || /^\s*\{\\rt/.test(head)) return "document";
  const text = b.length <= 5_000_000 ? plainText(b) : null;
  if (text !== null && text.trim()) {
    if (isPrivateKey(text)) return "private-key";
    if (/-----BEGIN (X509 |TRUSTED )?CERTIFICATE-----/.test(text)) return "certificate";
    if (/^untrusted comment:/.test(text) && /^trusted comment:/m.test(text)) return "signature";
    if (/^(bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|lnk|reg)$/.test(ending)) return "program";
    return "text";
  }
  if (starts(b, 0x30, 0x82) && /^(cer|crt|der)$/.test(ending)) return "certificate";
  return "other";
}
