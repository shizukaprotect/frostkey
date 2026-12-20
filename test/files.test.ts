import { test } from "node:test";
import assert from "node:assert/strict";
import { encryptStream, openEncrypted, bytesSource, fileFormat } from "../src/files.ts";
import { encryptFile } from "../src/core.ts";

const KDF = { id: "pbkdf2", iterations: 100_000 } as const;
const CHUNK = 4096;

function random(n: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65536) crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65536)));
  return out;
}
async function seal(data: Uint8Array<ArrayBuffer>, name = "veri.bin", chunkSize = CHUNK): Promise<Uint8Array<ArrayBuffer>> {
  const parts: Uint8Array[] = [];
  for await (const p of encryptStream(bytesSource(data), name, "pw", { kdf: KDF, chunkSize })) parts.push(p);
  return new Uint8Array(Buffer.concat(parts));
}
async function unseal(blob: Uint8Array<ArrayBuffer>, pw = "pw"): Promise<{ name: string; data: Uint8Array }> {
  const f = await openEncrypted(bytesSource(blob), pw);
  const parts: Uint8Array[] = [];
  for await (const c of f.chunks()) parts.push(c);
  return { name: f.name, data: new Uint8Array(Buffer.concat(parts)) };
}

test("round trip for empty, small, exact-multiple and multi-chunk files", async () => {
  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 5 * CHUNK, 5 * CHUNK + 123]) {
    const data = random(size);
    const blob = await seal(data, "rapor ❄.pdf");
    assert.equal(fileFormat(blob), "FKF2");
    const out = await unseal(blob);
    assert.equal(out.name, "rapor ❄.pdf");
    assert.deepEqual(out.data, data, `size ${size}`);
  }
});

test("wrong password is rejected before any data is produced", async () => {
  await assert.rejects(openEncrypted(bytesSource(await seal(random(100))), "nope"), /wrong password/);
});

test("truncation at a chunk boundary is detected", async () => {
  const blob = await seal(random(3 * CHUNK));
  const cut = blob.slice(0, blob.length - (CHUNK + 16)); // drop the whole last chunk
  await assert.rejects(unseal(cut), /truncated/);
});

test("reordering chunks or flipping a bit is detected", async () => {
  const blob = await seal(random(3 * CHUNK));
  const first = 48 + 272;
  const swapped = blob.slice();
  swapped.set(blob.subarray(first + (CHUNK + 16), first + 2 * (CHUNK + 16)), first);
  swapped.set(blob.subarray(first, first + CHUNK + 16), first + CHUNK + 16);
  await assert.rejects(unseal(swapped), /tampered/);
  const flipped = blob.slice(); flipped[first + 10]! ^= 1;
  await assert.rejects(unseal(flipped), /tampered/);
});

test("chunks from another file encrypted with the same password do not fit", async () => {
  const a = await seal(random(2 * CHUNK)), b = await seal(random(2 * CHUNK));
  const mixed = a.slice(); mixed.set(b.subarray(48 + 272, 48 + 272 + CHUNK + 16), 48 + 272);
  await assert.rejects(unseal(mixed), /tampered/);
});

test("legacy FKF1 files still open", async () => {
  const data = random(5000);
  const legacy = await encryptFile(data, "eski.txt", "pw", 100_000);
  assert.equal(fileFormat(legacy), "FKF1");
  const out = await unseal(legacy);
  assert.equal(out.name, "eski.txt");
  assert.deepEqual(out.data, data);
});
