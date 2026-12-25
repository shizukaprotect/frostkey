// Encoding helpers shared by the other modules.

export function toHex(buf: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function toBase64(buf: ArrayBuffer | Uint8Array): string {
  let s = "";
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromBase64(str: string): Uint8Array<ArrayBuffer> {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function fromBase64Url(str: string): Uint8Array<ArrayBuffer> {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return fromBase64(s);
}

export const toBase64Url = (buf: ArrayBuffer | Uint8Array): string =>
  toBase64(buf).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

/** Base64url as RFC 7515 defines it, or null. Looser decoding would give the same bytes many spellings. */
export function strictBase64Url(str: string): Uint8Array<ArrayBuffer> | null {
  const bytes = /^[A-Za-z0-9_-]*$/.test(str) && str.length % 4 !== 1 ? fromBase64Url(str) : null;
  // The last character may hold unused bits; they must be zero.
  return bytes && toBase64Url(bytes) === str ? bytes : null;
}

/** Joins byte strings. */
export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
