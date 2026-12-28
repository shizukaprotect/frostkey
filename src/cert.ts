// Reads X.509 certificates (RFC 5280): who they are for, until when, who signed them, and what is wrong with them.
// Whether a browser would trust one also depends on its list of authorities and on revocation, which this does not know.
import { concat, fromBase64, toHex } from "./bytes.ts";
import { dotted, parseSpki, report, tlv, type KeyReport, type Tlv } from "./keys.ts";

type Bytes = Uint8Array<ArrayBuffer>;
export type CertProblem = "expired" | "early" | "soon" | "weak-signature" | "no-names" | "long" | "self-signed" | "weak-key" | "bad-signature" | "wrong-host" | "old-version" | "odd-key";
export interface Certificate {
  subject: [string, string][];
  issuer: [string, string][];
  /** Names it is valid for: host names, addresses, e-mail. */
  names: { kind: "dns" | "ip" | "mail" | "uri"; value: string }[];
  from: number;
  until: number;
  serial: string;
  authority: boolean;
  uses: string[];
  signature: string;
  key: KeyReport | null;
  sha256: string;
  sha1: string;
  selfIssued: boolean;
  /** Index of the certificate in the text that signed this one; checked with its key. */
  signedBy: number | null;
  problems: { code: CertProblem; bad: boolean }[];
}

const bad = (): Error => new Error("the certificate is malformed");
const ATTRIBUTES: Record<string, string> = {
  "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber", "2.5.4.9": "street", "2.5.4.17": "postalCode",
  "2.5.4.4": "SN", "2.5.4.42": "GN", "2.5.4.12": "title", "2.5.4.97": "organizationIdentifier", "1.2.840.113549.1.9.1": "email", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
};
interface Algorithm { name: string; hash?: string; kind?: "RSA" | "PSS" | "EC" | "Ed25519"; weak?: boolean }
const ALGORITHMS: Record<string, Algorithm> = {
  "1.2.840.113549.1.1.2": { name: "MD2 + RSA", weak: true }, "1.2.840.113549.1.1.4": { name: "MD5 + RSA", weak: true }, "1.2.840.113549.1.1.5": { name: "SHA-1 + RSA", hash: "SHA-1", kind: "RSA", weak: true },
  "1.2.840.113549.1.1.11": { name: "SHA-256 + RSA", hash: "SHA-256", kind: "RSA" }, "1.2.840.113549.1.1.12": { name: "SHA-384 + RSA", hash: "SHA-384", kind: "RSA" }, "1.2.840.113549.1.1.13": { name: "SHA-512 + RSA", hash: "SHA-512", kind: "RSA" },
  "1.2.840.113549.1.1.10": { name: "RSA-PSS", kind: "PSS" }, "1.2.840.10045.4.1": { name: "SHA-1 + ECDSA", hash: "SHA-1", kind: "EC", weak: true },
  "1.2.840.10045.4.3.2": { name: "SHA-256 + ECDSA", hash: "SHA-256", kind: "EC" }, "1.2.840.10045.4.3.3": { name: "SHA-384 + ECDSA", hash: "SHA-384", kind: "EC" }, "1.2.840.10045.4.3.4": { name: "SHA-512 + ECDSA", hash: "SHA-512", kind: "EC" },
  "1.3.101.112": { name: "Ed25519", kind: "Ed25519" },
};
const HASHES: Record<string, string> = { "1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.1": "SHA-256", "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512" };
const USES = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"];
const EXTENDED: Record<string, string> = { "1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth", "1.3.6.1.5.5.7.3.3": "codeSigning", "1.3.6.1.5.5.7.3.4": "emailProtection", "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning", "2.5.29.37.0": "any" };

// ---------- DER ----------
/** The parts of a constructed value. */
function parts(b: Uint8Array, v: Tlv): Tlv[] {
  const out: Tlv[] = [];
  for (let at = v.start; at < v.end; at = out.at(-1)!.end) out.push(tlv(b, at, v.end));
  return out;
}
const oidOf = (b: Uint8Array, v: Tlv | undefined): string => { if (v?.tag !== 6) throw bad(); return dotted(toHex(b.subarray(v.start, v.end))); };
function textOf(b: Uint8Array, v: Tlv): string {
  const body = b.slice(v.start, v.end);
  const label = v.tag === 30 ? "utf-16be" : v.tag === 12 ? "utf-8" : v.tag === 20 ? "iso-8859-1" : "utf-8";
  if (v.tag === 28) return String.fromCodePoint(...Array.from({ length: body.length >> 2 }, (_, i) => new DataView(body.buffer).getUint32(4 * i)).map((c) => (c < 0x110000 ? c : 0xfffd)));
  return new TextDecoder(label).decode(body).replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "\ufffd"); // nothing that could disguise a name
}
function nameOf(b: Uint8Array, v: Tlv): [string, string][] {
  return parts(b, v).flatMap((set) => parts(b, set).map((pair): [string, string] => {
    const [id, value] = parts(b, pair);
    if (!value) throw bad();
    const oid = oidOf(b, id);
    return [ATTRIBUTES[oid] ?? oid, textOf(b, value)];
  }));
}
function timeOf(b: Uint8Array, v: Tlv | undefined): number {
  const s = v ? String.fromCharCode(...b.subarray(v.start, v.end)) : "";
  const m = v?.tag === 23 ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s) : v?.tag === 24 ? /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s) : null;
  if (!m) throw bad();
  const year = Number(m[1]) + (v!.tag === 24 ? 0 : Number(m[1]) < 50 ? 2000 : 1900);
  const date = new Date(0);
  date.setUTCFullYear(year, Number(m[2]) - 1, Number(m[3]));
  date.setUTCHours(Number(m[4]), Number(m[5]), Number(m[6] ?? 0));
  return date.getTime();
}
function addressOf(b: Uint8Array): string {
  if (b.length === 4) return b.join(".");
  if (b.length !== 16) return toHex(b);
  const groups = Array.from({ length: 8 }, (_, i) => (b[2 * i]! * 256 + b[2 * i + 1]!).toString(16));
  return new URL(`http://[${groups.join(":")}]`).hostname.slice(1, -1); // the short spelling
}

// ---------- one certificate ----------
interface Raw extends Certificate { signed: Bytes; value: Bytes; algorithm: Algorithm; spki: Bytes; subjectDer: string; issuerDer: string }
async function read(der: Bytes): Promise<Raw> {
  const outer = tlv(der, 0);
  if (outer.tag !== 0x30) throw bad();
  const b = der.slice(0, outer.end), [body, algorithmId, signatureBits, extra] = parts(b, outer);
  if (body?.tag !== 0x30 || algorithmId?.tag !== 0x30 || signatureBits?.tag !== 3 || extra) throw bad();
  const fields = parts(b, body), version = fields[0]?.tag === 0xa0 ? b[parts(b, fields.shift()!)[0]!.start]! + 1 : 1;
  const [serial, , issuer, validity, subject, spki, ...rest] = fields;
  if (serial?.tag !== 2 || issuer?.tag !== 0x30 || validity?.tag !== 0x30 || subject?.tag !== 0x30 || spki?.tag !== 0x30) throw bad();
  const whole = (v: Tlv): Bytes => { let at = body.start; for (const f of parts(b, body)) { if (f === v || f.start === v.start) return b.slice(at, v.end); at = f.end; } throw bad(); };
  const [from, until] = parts(b, validity);

  const out: Raw = {
    subject: nameOf(b, subject), issuer: nameOf(b, issuer), names: [], from: timeOf(b, from), until: timeOf(b, until),
    serial: toHex(b.subarray(serial.start, serial.end)).replace(/^00(?=..)/, ""), authority: false, uses: [], signature: "", key: null,
    sha256: toHex(await crypto.subtle.digest("SHA-256", b)), sha1: toHex(await crypto.subtle.digest("SHA-1", b)), selfIssued: false, signedBy: null, problems: [],
    signed: b.slice(outer.start, body.end), value: b.slice(signatureBits.start + 1, signatureBits.end), algorithm: { name: "" }, spki: whole(spki), subjectDer: toHex(whole(subject)), issuerDer: toHex(whole(issuer)),
  };
  // ----- extensions -----
  let named = false;
  for (const wrap of rest.filter((v) => v.tag === 0xa3)) for (const ext of parts(b, parts(b, wrap)[0] ?? wrap)) {
    const [id, ...more] = parts(b, ext), octets = more.at(-1);
    if (octets?.tag !== 4) throw bad();
    const value = tlv(b, octets.start, octets.end);
    switch (oidOf(b, id)) {
      case "2.5.29.17": // subject alternative names
        named = true;
        for (const n of parts(b, value)) {
          const kind = ({ 0x81: "mail", 0x82: "dns", 0x86: "uri", 0x87: "ip" } as const)[n.tag as 0x81];
          if (kind) out.names.push({ kind, value: n.tag === 0x87 ? addressOf(b.subarray(n.start, n.end)) : textOf(b, n) });
        }
        break;
      case "2.5.29.19": { const [flag] = parts(b, value); out.authority = flag?.tag === 1 && b[flag.start] !== 0; break; }
      case "2.5.29.15": USES.forEach((use, i) => { if ((b[value.start + 1 + (i >> 3)] ?? 0) & (128 >> (i & 7)) && value.start + 1 + (i >> 3) < value.end) out.uses.push(use); }); break;
      case "2.5.29.37": for (const u of parts(b, value)) { const oid = oidOf(b, u); out.uses.push(EXTENDED[oid] ?? oid); } break;
    }
  }
  // ----- algorithms -----
  const [algorithm, options] = parts(b, algorithmId), oid = oidOf(b, algorithm);
  out.algorithm = ALGORITHMS[oid] ?? { name: oid };
  if (out.algorithm.kind === "PSS" && options?.tag === 0x30) {
    const first = parts(b, options).find((v) => v.tag === 0xa0), hash = first ? HASHES[oidOf(b, parts(b, parts(b, first)[0]!)[0])] : "SHA-1";
    out.algorithm = { kind: "PSS", name: `${hash ?? "?"} + RSA-PSS`, ...(hash ? { hash, weak: hash === "SHA-1" } : {}) };
  }
  out.signature = out.algorithm.name;
  const problem = (code: CertProblem, isBad: boolean): void => { out.problems.push({ code, bad: isBad }); };
  try {
    const { key, pssOnly } = parseSpki(out.spki);
    out.key = await report("certificate", key, out.spki, null, pssOnly);
    if (out.key.problems.some((p) => p.bad)) problem("weak-key", true);
  } catch { problem("odd-key", false); }
  if (version < 3) problem("old-version", false);
  if (!named && !out.authority && version >= 3) problem("no-names", false);
  out.selfIssued = out.subjectDer === out.issuerDer;
  return out;
}

/** ECDSA signatures are two numbers in DER; Web Crypto wants them side by side. */
function plainEcdsa(value: Bytes, size: number): Bytes {
  const [r, s] = parts(value, tlv(value, 0)).map((v) => value.slice(v.start, v.end).subarray(Math.max(0, v.end - v.start - size)));
  if (!r || !s) throw bad();
  const pad = (n: Uint8Array): Uint8Array => concat(new Uint8Array(size - n.length), n);
  return concat(pad(r), pad(s));
}
/** Did the key of `parent` sign `cert`? null if this browser cannot tell. */
async function signedWith(cert: Raw, parent: Raw): Promise<boolean | null> {
  const { kind, hash } = cert.algorithm, curve = parent.key?.name ?? "";
  if (!kind || (!hash && kind !== "Ed25519")) return null;
  try {
    const importAs: Record<string, RsaHashedImportParams | EcKeyImportParams | AlgorithmIdentifier> = {
      RSA: { name: "RSASSA-PKCS1-v1_5", hash: hash! }, PSS: { name: "RSA-PSS", hash: hash! }, EC: { name: "ECDSA", namedCurve: curve }, Ed25519: "Ed25519",
    };
    const key = await crypto.subtle.importKey("spki", parent.spki, importAs[kind]!, false, ["verify"]);
    const size = curve === "P-521" ? 66 : curve === "P-384" ? 48 : 32, length = ({ "SHA-1": 20, "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 } as Record<string, number>)[hash ?? ""] ?? 32;
    const how = kind === "PSS" ? { name: "RSA-PSS", saltLength: length } : kind === "EC" ? { name: "ECDSA", hash: hash! } : importAs[kind]!;
    return await crypto.subtle.verify(how, key, kind === "EC" ? plainEcdsa(cert.value, size) : cert.value, cert.signed);
  } catch { return null; }
}

/** Is the certificate made for this host (RFC 6125)? A * stands for one whole label. */
export function fitsHost(names: Certificate["names"], host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return names.some(({ kind, value }) => {
    const v = value.toLowerCase();
    if (kind === "ip") return v === h.replace(/^\[|\]$/g, "");
    return kind === "dns" && (v === h || (v.startsWith("*.") && h.includes(".") && v.slice(1) === h.slice(h.indexOf("."))));
  });
}

const DAY = 86_400_000;
export const MAX_CERTS = 30;
/** Every certificate in a text (PEM) or a file (DER). */
export async function readCertificates(input: string | Bytes, now = Date.now(), host = ""): Promise<Certificate[]> {
  let ders: Bytes[] = [];
  const text = typeof input === "string" ? input : input[0] === 0x30 ? "" : new TextDecoder().decode(input);
  if (text) {
    if (!text.trim()) throw new Error("paste a certificate or choose a file");
    ders = [...text.matchAll(/-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----([\s\S]+?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----/g)].map((m) => {
      try { return fromBase64(m[1]!.replace(/\s+/g, "")); } catch { throw bad(); }
    });
    if (!ders.length) throw new Error("there is no certificate in this text");
    if (ders.length > MAX_CERTS) throw new Error("too many certificates at once");
  } else if (typeof input !== "string") ders = [input];
  else throw new Error("paste a certificate or choose a file");

  let all: Raw[];
  try { all = await Promise.all(ders.map(read)); } catch { throw bad(); }
  for (const c of all) {
    const problem = (code: CertProblem, isBad: boolean): void => { c.problems.push({ code, bad: isBad }); };
    if (now > c.until) problem("expired", true);
    else if (now < c.from) problem("early", true);
    else if (c.until - now < 30 * DAY && c.until - c.from > 30 * DAY) problem("soon", false);
    // browsers refuse server certificates that were issued for longer
    if (!c.authority && c.until - c.from > 398 * DAY && c.from > Date.UTC(2020, 8, 1)) problem("long", false);
    if (c.selfIssued) {
      const own = await signedWith(c, c);
      if (own === false) problem("bad-signature", true);
      if (!c.authority) problem("self-signed", false);
    } else {
      if (c.algorithm.weak) problem("weak-signature", true);
      const parents = all.filter((p) => p !== c && p.subjectDer === c.issuerDer), answers = await Promise.all(parents.map((p) => signedWith(c, p)));
      const found = answers.indexOf(true);
      if (found >= 0) c.signedBy = all.indexOf(parents[found]!);
      else if (answers.length && answers.every((a) => a === false)) problem("bad-signature", true);
    }
  }
  if (host && !fitsHost(all[0]!.names, host)) all[0]!.problems.push({ code: "wrong-host", bad: true });
  return all.map(({ signed: _s, value: _v, algorithm: _a, spki: _k, subjectDer: _d, issuerDer: _i, ...c }) => c);
}
