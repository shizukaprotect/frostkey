// The codes of two-step verification: HOTP (RFC 4226) and TOTP (RFC 6238), and the otpauth:// links
// that websites put into their QR codes.
import { fromBase32, toBase32 } from "./base32.ts";

export type OtpHash = "SHA-1" | "SHA-256" | "SHA-512";
export interface Otp {
  secret: Uint8Array<ArrayBuffer>;
  hash: OtpHash;
  digits: number;
  /** Seconds that a code is valid, or null if codes are counted instead (HOTP). */
  period: number | null;
  counter: number;
  issuer: string;
  account: string;
}
const HASHES: Record<string, OtpHash> = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

export async function hotp(secret: Uint8Array<ArrayBuffer>, counter: number, digits: number, hash: OtpHash): Promise<string> {
  const message = new DataView(new ArrayBuffer(8));
  message.setUint32(0, Math.floor(counter / 2 ** 32));
  message.setUint32(4, counter % 2 ** 32);
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash }, false, ["sign"]);
  const mac = new DataView(await crypto.subtle.sign("HMAC", key, message));
  // the last four bits say which four bytes become the number
  const number = mac.getUint32(mac.getUint8(mac.byteLength - 1) & 15) & 0x7fffffff;
  return String(number % 10 ** digits).padStart(digits, "0");
}
/** Which code is due at a time in seconds. */
export const counterAt = (otp: Otp, seconds: number): number => (otp.period === null ? otp.counter : Math.floor(seconds / otp.period));
export const codeFor = (otp: Otp, counter: number): Promise<string> => hotp(otp.secret, counter, otp.digits, otp.hash);

/** Reads what a website shows: the secret alone, or the whole otpauth:// link. */
export function parseOtp(text: string): Otp {
  const s = text.trim();
  if (!s) throw new Error("enter the secret first");
  if (/^otpauth-migration:/i.test(s)) throw new Error("this is an export of Google Authenticator, which FrostKey cannot read");
  const plain: Otp = { secret: new Uint8Array(), hash: "SHA-1", digits: 6, period: 30, counter: 0, issuer: "", account: "" };
  const link = /^otpauth:\/\/([^/?]*)\/([^?]*)\?(.*)$/is.exec(s);
  if (!link && /^[a-z][a-z0-9+.-]*:/i.test(s)) throw new Error("this link is not for two-step verification");
  const fields = new URLSearchParams(link?.[3] ?? "");
  const secret = fromBase32(link ? fields.get("secret") ?? "" : s, true);
  if (!secret?.length) throw new Error("the secret is not valid Base32: it has only the letters A to Z and the digits 2 to 7");
  if (!link) return { ...plain, secret };
  const kind = link[1]!.toLowerCase();
  if (kind !== "totp" && kind !== "hotp") throw new Error("this link is not for two-step verification");
  const whole = (name: string, otherwise: number, least: number, most: number): number => {
    const raw = fields.get(name);
    if (raw === null) return otherwise;
    const value = /^\d+$/.test(raw) ? Number(raw) : NaN;
    if (!(value >= least && value <= most)) throw new Error("this link asks for something unusual that FrostKey does not support");
    return value;
  };
  const hash = HASHES[(fields.get("algorithm") ?? "SHA1").toUpperCase().replace("-", "")];
  if (!hash) throw new Error("this link asks for something unusual that FrostKey does not support");
  let label = link[2]!;
  try { label = decodeURIComponent(label); } catch { /* shown as it is */ }
  const [, issuer = "", account = label] = /^([^:]*):\s*(.*)$/s.exec(label) ?? [];
  return {
    secret, hash, digits: whole("digits", 6, 6, 8), period: kind === "hotp" ? null : whole("period", 30, 5, 3600),
    counter: whole("counter", 0, 0, Number.MAX_SAFE_INTEGER - 1), issuer: fields.get("issuer") || issuer, account,
  };
}
/** The link for an authenticator app. */
export function otpLink(otp: Otp): string {
  const label = [otp.issuer, otp.account || "FrostKey"].filter(Boolean).map(encodeURIComponent).join(":");
  const fields = [`secret=${toBase32(otp.secret)}`];
  if (otp.issuer) fields.push(`issuer=${encodeURIComponent(otp.issuer)}`);
  if (otp.hash !== "SHA-1") fields.push(`algorithm=${otp.hash.replace("-", "")}`);
  if (otp.digits !== 6) fields.push(`digits=${otp.digits}`);
  if (otp.period === null) fields.push(`counter=${otp.counter}`);
  else if (otp.period !== 30) fields.push(`period=${otp.period}`);
  return `otpauth://${otp.period === null ? "hotp" : "totp"}/${label}?${fields.join("&")}`;
}
