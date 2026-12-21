// Streaming file encryption (FKF2): the file is read and encrypted in 1 MiB chunks, so large files
// never have to sit in memory as one buffer.
//
// Layout (integers big-endian):
//   header (48 bytes)  "FKF2" | kdf (9) | salt (16) | nonce prefix (7) | chunk size u32 | reserved (8, zero)
//   chunk 0            metadata: 256-byte plaintext (name length u16 | UTF-8 name | padding | file size u64)
//   chunks 1..n        file data, `chunk size` bytes each except the last
// Every chunk is AES-256-GCM with the whole header as additional data and the nonce
//   prefix (7) | chunk index u32 (4) | last-chunk flag (1)
// This is the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár 2015): the index stops
// chunks from being reordered or swapped between files, and the flag on the final chunk stops
// truncation. Legacy FKF1 files (whole file in one GCM message) still decrypt.

import { deriveAesKey, encodeKdf, decodeKdf, checkCost, DEFAULT_KDF, KDF_BYTES, type Kdf } from "./kdf.ts";
import { decryptFile as decryptLegacy, safeFileName, PBKDF2_ITERATIONS } from "./core.ts";

const MAGIC2 = new TextEncoder().encode("FKF2");
const MAGIC1 = new TextEncoder().encode("FKF1");
const HEADER = 48;
const META = 256;
const TAG = 16;
export const DEFAULT_CHUNK = 1024 * 1024;
export const MAX_STREAM_BYTES = 4 * 1024 * 1024 * 1024; // 4 GiB
const CHUNK_MIN = 4 * 1024, CHUNK_MAX = 16 * 1024 * 1024;
const LEGACY_MAX = 256 * 1024 * 1024;

/** Random-access byte source: a File/Blob in the browser, a Uint8Array in tests. */
export interface ByteSource {
  readonly size: number;
  read(offset: number, length: number): Promise<Uint8Array<ArrayBuffer>>;
}

export function bytesSource(data: Uint8Array<ArrayBuffer>): ByteSource {
  return { size: data.length, read: async (o, l) => data.slice(o, o + l) };
}

export function blobSource(blob: Blob): ByteSource {
  return { size: blob.size, read: async (o, l) => new Uint8Array(await blob.slice(o, o + l).arrayBuffer()) };
}

const startsWith = (data: Uint8Array, magic: Uint8Array): boolean => magic.every((b, i) => data[i] === b);

export function fileFormat(head: Uint8Array): "FKF2" | "FKF1" | null {
  return startsWith(head, MAGIC2) ? "FKF2" : startsWith(head, MAGIC1) ? "FKF1" : null;
}

function chunkIv(prefix: Uint8Array, index: number, last: boolean): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(12);
  iv.set(prefix, 0);
  new DataView(iv.buffer).setUint32(7, index);
  iv[11] = last ? 1 : 0;
  return iv;
}

export interface EncryptOptions {
  kdf?: Kdf;
  chunkSize?: number;
}

/** Yields the encrypted file piece by piece: header, metadata chunk, then the data chunks. */
export async function* encryptStream(src: ByteSource, name: string, password: string, opts: EncryptOptions = {}): AsyncGenerator<Uint8Array<ArrayBuffer>> {
  const kdf = opts.kdf ?? DEFAULT_KDF;
  const chunkSize = opts.chunkSize ?? DEFAULT_CHUNK;
  if (!password) throw new Error("password is required");
  if (chunkSize < CHUNK_MIN || chunkSize > CHUNK_MAX) throw new RangeError("bad chunk size");
  if (src.size > MAX_STREAM_BYTES) throw new Error("file is larger than 4 GB");

  const header = new Uint8Array(HEADER);
  header.set(MAGIC2, 0);
  header.set(encodeKdf(kdf), 4);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prefix = crypto.getRandomValues(new Uint8Array(7));
  header.set(salt, 4 + KDF_BYTES);
  header.set(prefix, 4 + KDF_BYTES + 16);
  new DataView(header.buffer).setUint32(4 + KDF_BYTES + 16 + 7, chunkSize);
  const key = await deriveAesKey(password, salt, kdf);
  yield header;

  const n = Math.ceil(src.size / chunkSize);
  const meta = new Uint8Array(META);
  const nameBytes = new TextEncoder().encode(safeFileName(name));
  const mv = new DataView(meta.buffer);
  mv.setUint16(0, nameBytes.length);
  meta.set(nameBytes, 2);
  mv.setBigUint64(META - 8, BigInt(src.size));
  const seal = async (index: number, last: boolean, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> =>
    new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: chunkIv(prefix, index, last), additionalData: header }, key, data));
  yield await seal(0, n === 0, meta);

  for (let i = 1; i <= n; i++) {
    const offset = (i - 1) * chunkSize;
    const plain = await src.read(offset, Math.min(chunkSize, src.size - offset));
    yield await seal(i, i === n, plain);
    plain.fill(0);
  }
}

export interface OpenedFile {
  name: string;
  size: number;
  format: "FKF2" | "FKF1";
  kdf: Kdf;
  /** Decrypted data in order. Fully consume it before trusting the result: the end-of-file check happens last. */
  chunks(): AsyncGenerator<Uint8Array<ArrayBuffer>>;
}

/** Checks the password and reads the metadata; the data is decrypted lazily by `chunks()`. */
export async function openEncrypted(src: ByteSource, password: string, legacyIterations = PBKDF2_ITERATIONS): Promise<OpenedFile> {
  const head = await src.read(0, Math.min(HEADER, src.size));
  const format = fileFormat(head);
  if (!format) throw new Error("not a FrostKey file");

  if (format === "FKF1") {
    if (src.size > LEGACY_MAX + 1024) throw new Error("file is larger than 256 MB");
    const { name, data } = await decryptLegacy(await src.read(0, src.size), password);
    const iterations = new DataView(head.buffer).getUint32(4) || legacyIterations;
    return {
      name, size: data.length, format, kdf: { id: "pbkdf2", iterations },
      async *chunks() { yield data; },
    };
  }

  if (src.size < HEADER + META + TAG) throw new Error("file is truncated");
  const kdf = decodeKdf(head.subarray(4, 4 + KDF_BYTES));
  const salt = head.slice(4 + KDF_BYTES, 4 + KDF_BYTES + 16);
  const prefix = head.slice(4 + KDF_BYTES + 16, 4 + KDF_BYTES + 23);
  const chunkSize = new DataView(head.buffer).getUint32(4 + KDF_BYTES + 23);
  if (chunkSize < CHUNK_MIN || chunkSize > CHUNK_MAX) throw new Error("file is corrupted");
  await checkCost(kdf);
  const key = await deriveAesKey(password, salt, kdf);
  const open = async (index: number, last: boolean, data: Uint8Array<ArrayBuffer>, what: string): Promise<Uint8Array<ArrayBuffer>> => {
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: chunkIv(prefix, index, last), additionalData: head }, key, data));
    } catch {
      throw new Error(what);
    }
  };

  const dataBytes = src.size - HEADER - (META + TAG);
  const n = Math.ceil(dataBytes / (chunkSize + TAG));
  const meta = await open(0, n === 0, await src.read(HEADER, META + TAG), "wrong password or tampered file");
  const mv = new DataView(meta.buffer);
  const nameLen = mv.getUint16(0);
  if (2 + nameLen > META - 8) throw new Error("file is corrupted");
  const name = safeFileName(new TextDecoder().decode(meta.subarray(2, 2 + nameLen)));
  const size = Number(mv.getBigUint64(META - 8));
  if (size !== dataBytes - n * TAG || Math.ceil(size / chunkSize) !== n) throw new Error("file is truncated or corrupted");

  return {
    name, size, format, kdf,
    async *chunks() {
      let offset = HEADER + META + TAG;
      for (let i = 1; i <= n; i++) {
        const len = Math.min(chunkSize + TAG, src.size - offset);
        yield await open(i, i === n, await src.read(offset, len), "file is truncated or tampered");
        offset += len;
      }
    },
  };
}
