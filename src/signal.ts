// What two browsers must know of each other to talk directly (WebRTC), small enough for a QR code. Usually a server
// carries this back and forth. Here one device shows it and the other reads it, so there is no server to trust: the
// fingerprint in the code is what proves that no one sits in between.
//
//   version and kind, 1 | setup, 1 | fragment, password: length and text | fingerprint, 32 | addresses: kind, address, port
import { concat, strictBase64Url, toBase64Url } from "./bytes.ts";

export interface Session { type: "offer" | "answer"; sdp: string }
const SETUP = ["actpass", "active", "passive"] as const;
const bad = (): Error => new Error("this is not a code for sending files");
export const PREFIX = "FKS1.";
const MAX_ADDRESSES = 8;

type Address = { kind: 4 | 6 | 7; bytes: Uint8Array; port: number; priority: number };
function readAddress(line: string): Address | null {
  const m = /^a=candidate:\S+ 1 udp (\d+) (\S+) (\d+) typ host/i.exec(line);
  if (!m) return null; // other kinds need a server
  const text = m[2]!, port = Number(m[3]), priority = Number(m[1]);
  if (!port || port > 65_535) return null;
  const name = /^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})\.local$/i.exec(text);
  if (name) return { kind: 7, port, priority, bytes: Uint8Array.from(name.slice(1).join("").match(/../g)!, (h) => parseInt(h, 16)) };
  if (/^\d+\.\d+\.\d+\.\d+$/.test(text)) return { kind: 4, port, priority, bytes: Uint8Array.from(text.split("."), Number) };
  try {
    const host = new URL(`http://[${text}]`).hostname.slice(1, -1), [left = "", right] = host.split("::");
    const groups = (s: string): number[] => (s ? s.split(":").map((g) => parseInt(g, 16)) : []), a = groups(left), c = right === undefined ? [] : groups(right);
    const all = [...a, ...new Array<number>(8 - a.length - c.length).fill(0), ...c];
    return { kind: 6, port, priority, bytes: Uint8Array.from(all.flatMap((g) => [g >> 8, g & 255])) };
  } catch { return null; }
}
const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
function writeAddress({ kind, bytes }: Address): string {
  if (kind === 4) return bytes.join(".");
  const h = hex(bytes);
  return kind === 7 ? `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}.local` : h.match(/.{4}/g)!.join(":");
}

export function packSession({ type, sdp }: Session): string {
  const lines = sdp.split(/\r?\n/), value = (name: string): string => lines.find((l) => l.startsWith(`a=${name}:`))?.slice(name.length + 3) ?? "";
  const enc = new TextEncoder(), fragment = enc.encode(value("ice-ufrag")), password = enc.encode(value("ice-pwd"));
  const print = /^sha-256 ((?:[0-9a-f]{2}:){31}[0-9a-f]{2})$/i.exec(value("fingerprint")), setup = SETUP.indexOf(value("setup") as "active");
  if (!print || fragment.length < 4 || password.length < 22 || fragment.length > 255 || password.length > 255 || setup < 0) throw new Error("this browser cannot connect directly");
  const seen = new Set<string>(), addresses = lines.map(readAddress).filter((a): a is Address => a !== null)
    // this device itself is no way for others to reach it, unless there is no other address at all
    .sort((a, b) => Number(isLoop(a)) - Number(isLoop(b)) || b.priority - a.priority)
    .filter((a, i, all) => { const k = `${hex(a.bytes)}:${a.port}`; if (seen.has(k) || (isLoop(a) && !isLoop(all[0]!))) return false; seen.add(k); return true; }).slice(0, MAX_ADDRESSES);
  if (!addresses.length) throw new Error("this device is in no network");
  return PREFIX + toBase64Url(concat(
    Uint8Array.of(type === "offer" ? 1 : 2, setup, fragment.length), fragment, Uint8Array.of(password.length), password,
    Uint8Array.from(print[1]!.split(":"), (h) => parseInt(h, 16)), ...addresses.flatMap((a) => [Uint8Array.of(a.kind), a.bytes, Uint8Array.of(a.port >> 8, a.port & 255)])));
}
const isLoop = (a: Address): boolean => (a.kind === 4 ? a.bytes[0] === 127 : a.kind === 6 && a.bytes.every((x, i) => x === (i === 15 ? 1 : 0)));

/** Finds the code in a text or link. */
export function sessionCode(text: string): string | null { return /FKS1\.[A-Za-z0-9_-]{60,900}/.exec(text)?.[0] ?? null; }

export function unpackSession(text: string): Session {
  const code = sessionCode(text), b = code && strictBase64Url(code.slice(PREFIX.length));
  if (!b) throw bad();
  let at = 0;
  const take = (n: number): Uint8Array => { if (at + n > b.length) throw bad(); return b.subarray(at, at += n); };
  const [kind, setup] = take(2);
  const word = (): string => { const s = String.fromCharCode(...take(take(1)[0]!)); if (!/^[A-Za-z0-9+/]{4,255}$/.test(s)) throw bad(); return s; }; // nothing that could add a line
  if ((kind !== 1 && kind !== 2) || !SETUP[setup!]) throw bad();
  const fragment = word(), password = word(), print = hex(take(32)).toUpperCase().match(/../g)!.join(":"), addresses: string[] = [];
  while (at < b.length) {
    const which = take(1)[0]!;
    if (which !== 4 && which !== 6 && which !== 7) throw bad();
    const bytes = take(which === 4 ? 4 : 16), [hi, lo] = take(2);
    addresses.push(`a=candidate:${addresses.length + 1} 1 udp ${2_113_937_151 - addresses.length * 256} ${writeAddress({ kind: which, bytes, port: 0, priority: 0 })} ${hi! * 256 + lo!} typ host`);
  }
  if (!addresses.length || addresses.length > MAX_ADDRESSES) throw bad();
  return {
    type: kind === 1 ? "offer" : "answer",
    sdp: ["v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0", "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0", ...addresses, "a=end-of-candidates",
      `a=ice-ufrag:${fragment}`, `a=ice-pwd:${password}`, `a=fingerprint:sha-256 ${print}`, `a=setup:${SETUP[setup!]}`, "a=mid:0", "a=sctp-port:5000", "a=max-message-size:262144", ""].join("\r\n"),
  };
}
