import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encryptAge, openAge, isAge, b64, unb64 } from "../src/age.ts";
import { bytesSource } from "../src/files.ts";

const PW = "frostkey-test";
const random = (n: number) => new Uint8Array(randomBytes(n));
const fixture = (name: string) => new Uint8Array(readFileSync(new URL(`./fixtures/${name}`, import.meta.url)));
const chunkBin = () => Uint8Array.from({ length: 65536 }, (_, i) => (i * 7 + 3) % 256);

async function collect(gen: AsyncIterable<Uint8Array>): Promise<Uint8Array<ArrayBuffer>> {
  const parts: Uint8Array[] = [];
  for await (const p of gen) parts.push(p);
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const enc = (data: Uint8Array<ArrayBuffer>, pw = PW, logN = 10) => collect(encryptAge(bytesSource(data), pw, { logN }));
async function dec(file: Uint8Array<ArrayBuffer>, pw = PW) {
  const opened = await openAge(bytesSource(file), pw);
  const data = await collect(opened.chunks());
  assert.equal(data.length, opened.size);
  return data;
}

test("decrypts files made by the age CLI (scrypt, log2 N = 18)", async () => {
  assert.equal(new TextDecoder().decode(await dec(fixture("hello.txt.age"))), "FrostKey and age agree.\n");
  assert.equal((await dec(fixture("empty.txt.age"))).length, 0);
  assert.deepEqual(await dec(fixture("chunk.bin.age")), chunkBin()); // exactly one full chunk
});

test("round trip at chunk boundaries", async () => {
  for (const n of [0, 1, 65535, 65536, 65537, 3 * 65536, 200_003]) {
    const data = crypto.getRandomValues(new Uint8Array(Math.min(n, 65536)));
    const big = new Uint8Array(n);
    for (let i = 0; i < n; i += data.length || 1) big.set(data.subarray(0, Math.min(data.length, n - i)), i);
    const file = await enc(big);
    assert.ok(isAge(file));
    assert.equal(file.length - file.indexOf(10, file.indexOf(45 /* '-' */, 30) + 4) - 1, 16 + Math.max(1, Math.ceil(n / 65536)) * 16 + n);
    assert.deepEqual(await dec(file), big, `size ${n}`);
  }
});

test("wrong password, tampering and truncation are rejected", async () => {
  const file = await enc(random(150_000));
  await assert.rejects(dec(file, "nope"), /wrong password/);
  const flipped = file.slice(); flipped[flipped.length - 100]! ^= 1;
  await assert.rejects(dec(flipped), /truncated or tampered/);
  await assert.rejects(dec(file.slice(0, file.length - (150_000 % 65536) - 16)), /truncated or tampered/); // drop the last chunk
  const text = new TextDecoder("latin1").decode(file);
  const macAt = text.indexOf("\n--- ") + 5;
  const badMac = file.slice(); badMac[macAt] = badMac[macAt] === 65 ? 66 : 65;
  await assert.rejects(dec(badMac), /wrong password or tampered|malformed/);
});

test("refuses key recipients, huge work factors and malformed headers", async () => {
  const head = (stanza: string) => new TextEncoder().encode(`age-encryption.org/v1\n${stanza}--- ${b64(new Uint8Array(32))}\n${"x".repeat(40)}`);
  await assert.rejects(openAge(bytesSource(head(`-> X25519 ${b64(new Uint8Array(32))}\n${b64(new Uint8Array(32))}\n`)), PW), /key, not a passphrase/);
  await assert.rejects(openAge(bytesSource(head(`-> scrypt ${b64(new Uint8Array(16))} 22\n${b64(new Uint8Array(32))}\n`)), PW), /too much memory/);
  await assert.rejects(openAge(bytesSource(head(`-> scrypt ${b64(new Uint8Array(16))} 018\n${b64(new Uint8Array(32))}\n`)), PW), /malformed/);
  await assert.rejects(openAge(bytesSource(head(`garbage\n`)), PW), /malformed/);
  await assert.rejects(openAge(bytesSource(new TextEncoder().encode("FKF2....")), PW), /not an age file/);
});

test("base64 is strict: no padding, no stray bits", () => {
  assert.equal(b64(new Uint8Array([1, 2, 3, 4])), "AQIDBA");
  assert.deepEqual(unb64("AQIDBA"), new Uint8Array([1, 2, 3, 4]));
  assert.throws(() => unb64("AQIDBA=="), /malformed/);
  assert.throws(() => unb64("AQIDBB"), /malformed/); // non-canonical last character
});

const hasAge = spawnSync("age", ["--version"]).status === 0;
test("interoperates with the age CLI both ways", { skip: !hasAge && "age CLI not installed" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "fk-age-"));
  const helper = new URL("./helpers/age-cli.py", import.meta.url).pathname;
  const data = random(65536 * 3 + 777);
  // ours -> age
  writeFileSync(join(dir, "ours.age"), await collect(encryptAge(bytesSource(data), "çok gizli parola", { logN: 14 })));
  execFileSync("python3", [helper, "decrypt", "çok gizli parola", join(dir, "ours.age"), join(dir, "ours.out")]);
  assert.deepEqual(new Uint8Array(readFileSync(join(dir, "ours.out"))), data);
  // age -> ours
  writeFileSync(join(dir, "plain.bin"), data);
  execFileSync("python3", [helper, "encrypt", "çok gizli parola", join(dir, "plain.bin"), join(dir, "theirs.age")]);
  assert.deepEqual(await dec(new Uint8Array(readFileSync(join(dir, "theirs.age"))), "çok gizli parola"), data);
});
