// UUIDs as RFC 9562 defines them.
import { toHex } from "./bytes.ts";

function format(bytes: Uint8Array, version: number): string {
  bytes[6] = (bytes[6]! & 0x0f) | (version << 4);
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  return toHex(bytes).replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-");
}
/** Version 4: 122 random bits. */
export const uuid4 = (): string => format(crypto.getRandomValues(new Uint8Array(16)), 4);

/** Version 7: the time in milliseconds, then 74 random bits. Newer ones sort after older ones. */
export function uuid7(now: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  for (let i = 0; i < 6; i++) bytes[i] = Math.floor(now / 2 ** (8 * (5 - i))) % 256;
  return format(bytes, 7);
}
