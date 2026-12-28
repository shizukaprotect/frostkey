// Base32 (RFC 4648), as two-step verification writes its secrets.
const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function toBase32(bytes: Uint8Array, padded = false): string {
  let out = "", held = 0, bits = 0;
  for (const b of bytes) {
    held = ((held << 8) | b) & 0xfff;
    for (bits += 8; bits >= 5; bits -= 5) out += LETTERS[(held >> (bits - 5)) & 31];
  }
  if (bits) out += LETTERS[(held << (5 - bits)) & 31];
  return padded ? out.padEnd(Math.ceil(out.length / 8) * 8, "=") : out;
}
/** Spaces, dashes, small letters and missing padding are fine; null for anything that is not Base32.
 *  `loose` ignores left over bits: some websites hand out secrets that were cut without regard to them. */
export function fromBase32(text: string, loose = false): Uint8Array<ArrayBuffer> | null {
  const letters = text.replace(/[\s-]/g, "").toUpperCase().replace(/=+$/, "");
  if (!/^[A-Z2-7]*$/.test(letters) || [1, 3, 6].includes(letters.length % 8)) return null;
  const out = new Uint8Array(Math.floor((letters.length * 5) / 8));
  let held = 0, bits = 0, at = 0;
  for (const c of letters) {
    held = ((held << 5) | LETTERS.indexOf(c)) & 0xfff;
    bits += 5;
    if (bits >= 8) { bits -= 8; out[at++] = held >> bits; }
  }
  return !loose && held & ((1 << bits) - 1) ? null : out;
}
