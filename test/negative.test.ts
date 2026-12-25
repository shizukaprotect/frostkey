// Systematic damage: one changed bit at every byte position, a cut at every length, and appended data
// for everything FrostKey encrypts. Large files get a sample that covers every field and chunk edge.
// Every copy must be refused, and with a message the app can show in both languages: an internal
// error (a RangeError from a short buffer, say) is a bug even though nothing was decrypted.
import { test } from "node:test";
import assert from "node:assert/strict";
import { pbkdf2Sync, createCipheriv, randomBytes } from "node:crypto";
import { decryptText, encryptFile, encryptText } from "../src/core.ts";
import { bytesSource, encryptStream, openEncrypted } from "../src/files.ts";
import { encryptAge, openAge } from "../src/age.ts";
import { setLang, translateError } from "../src/i18n.ts";

type Bytes = Uint8Array<ArrayBuffer>;
const KDF = { id: "pbkdf2", iterations: 100_000 } as const; // the least that decryption accepts
const PW = "pw";
const random = (n: number): Bytes => new Uint8Array(randomBytes(n));
const range = (n: number): number[] => [...Array(n).keys()];

async function collect(it: AsyncIterable<Uint8Array>): Promise<Bytes> {
  const parts: Uint8Array[] = [];
  for await (const p of it) parts.push(p);
  return new Uint8Array(Buffer.concat(parts));
}
const openFile = async (b: Bytes): Promise<Bytes> => collect((await openEncrypted(bytesSource(b), PW)).chunks());
const openAgeFile = async (b: Bytes): Promise<Bytes> => collect((await openAge(bytesSource(b), PW)).chunks());

/** Runs `open` on every damaged copy, a few at a time, and lists those that were not refused properly. */
async function survivors<T>(copies: Iterable<[string, T]>, open: (copy: T) => Promise<unknown>): Promise<string[]> {
  const out: string[] = [];
  const queue = [...copies];
  setLang("tr");
  try {
    await Promise.all(range(8).map(async () => {
      for (let job = queue.pop(); job; job = queue.pop()) {
        const [what, copy] = job;
        await open(copy).then(
          () => out.push(`${what}: accepted`),
          (e: Error) => { if (translateError(e.message) === e.message) out.push(`${what}: ${e.name} ${e.message}`); },
        );
      }
    }));
  } finally {
    setLang("en");
  }
  return out;
}
function* damaged(blob: Bytes, positions = range(blob.length), bits = [0]): Generator<[string, Bytes]> {
  for (const i of positions) {
    for (const bit of bits) {
      const copy = blob.slice();
      copy[i]! ^= 1 << bit;
      yield [`bit ${bit} of byte ${i}`, copy];
    }
    yield [`cut to ${i}`, blob.slice(0, i)];
  }
  for (const n of [1, 16, 17, 64]) yield [`${n} bytes added`, new Uint8Array(Buffer.concat([blob, new Uint8Array(n)]))];
}

test("FK2 text: every byte, every character and every length", async () => {
  // the three lengths of base64 ending: "", "=" and "=="
  for (const message of ["", "a", "ab"]) {
    const payload = await encryptText(message, PW, KDF);
    assert.equal(await decryptText(payload, PW), message);
    const bytes = new Uint8Array(Buffer.from(payload.slice(4), "base64"));
    if (message === "ab") assert.deepEqual(await survivors(damaged(bytes), (b) => decryptText(`FK2.${Buffer.from(b).toString("base64")}`, PW)), []);

    const chars: [string, string][] = range(payload.length).map((i) =>
      [`character ${i} changed`, `${payload.slice(0, i)}${payload[i] === "B" ? "C" : "B"}${payload.slice(i + 1)}`]);
    // a lost closing "=" takes nothing with it; anything shorter does
    const full = payload.replace(/=+$/, "").length;
    for (const i of range(full)) chars.push([`cut to ${i} characters`, payload.slice(0, i)]);
    for (let i = full; i < payload.length; i++) assert.equal(await decryptText(payload.slice(0, i), PW), message);
    // the letter after the last one stands for the same bytes when its lowest bits are unused
    const last = full - 1;
    chars.push(["next letter at the end", payload.slice(0, last) + String.fromCharCode(payload.charCodeAt(last) + 1) + payload.slice(last + 1)]);
    for (const tail of ["=", "A", "AAAA", ".", ".x", " x"]) chars.push([`${JSON.stringify(tail)} added`, payload + tail]);
    assert.deepEqual(await survivors(chars, (p) => decryptText(p, PW)), []);
  }
});

test("FK2 text still opens after a mail program has wrapped it", async () => {
  const payload = await encryptText("Gizli mesaj ❄ ".repeat(20), PW, KDF);
  assert.equal(await decryptText(`\n${payload.replace(/.{60}/g, "$&\r\n")} \n`, PW), "Gizli mesaj ❄ ".repeat(20));
});

test("FK1 text (legacy): every byte and every length", async () => {
  const salt = random(16), iv = random(12), iterations = 1000;
  const cipher = createCipheriv("aes-256-gcm", pbkdf2Sync(PW, salt, iterations, 32, "sha256"), iv);
  const bytes = new Uint8Array(Buffer.concat([salt, iv, cipher.update("eski"), cipher.final(), cipher.getAuthTag()]));
  const open = (b: Bytes): Promise<string> => decryptText(`FK1.${Buffer.from(b).toString("base64")}`, PW, iterations);
  assert.equal(await open(bytes), "eski");
  assert.deepEqual(await survivors(damaged(bytes, undefined, range(8)), open), []);
});

test("FKF2 file: every byte and every length of a small one, and a sample of an empty one", async () => {
  for (const size of [0, 40]) {
    const data = random(size);
    const blob = await collect(encryptStream(bytesSource(data), "a.txt", PW, { kdf: KDF, chunkSize: 4096 }));
    assert.deepEqual(await openFile(blob), data);
    assert.deepEqual(await survivors(damaged(blob, size ? undefined : sample(blob.length, [48], 9)), openFile), [], `size ${size}`);
  }
});

/** Every `step`th position, and all of them within `near` bytes of each edge. */
function sample(length: number, edges: number[], step: number, near = 2): number[] {
  const set = new Set(range(Math.ceil(length / step)).map((i) => i * step));
  for (const e of [...edges, length]) for (let i = e - near; i < e + near; i++) if (i >= 0 && i < length) set.add(i);
  return [...set];
}

test("FKF2 file with several chunks: a covering sample", async () => {
  const data = random(3 * 4096 + 50), chunk = 4096 + 16, start = 48 + 272;
  const blob = await collect(encryptStream(bytesSource(data), "a.txt", PW, { kdf: KDF, chunkSize: 4096 }));
  assert.deepEqual(await openFile(blob), data);
  const positions = sample(blob.length, [start, ...range(4).flatMap((i) => [start + i * chunk, start + (i + 1) * chunk - 16])].filter((e) => e < blob.length), 211);
  assert.deepEqual(await survivors(damaged(blob, positions), openFile), []);
});

test("FKF1 file (legacy): every byte and every length", async () => {
  const blob = await encryptFile(random(20), "a.txt", PW, KDF.iterations);
  assert.equal((await openFile(blob)).length, 20);
  assert.deepEqual(await survivors(damaged(blob), openFile), []);
});

test("age file: every bit and every length of a small one", async () => {
  for (const size of [0, 40]) {
    const data = random(size);
    const blob = await collect(encryptAge(bytesSource(data), PW, { logN: 1 }));
    assert.deepEqual(await openAgeFile(blob), data);
    // A changed work factor could ask for 2^20: bits that turn "1" into a larger digit are cheap, so all are tried.
    assert.deepEqual(await survivors(damaged(blob, undefined, range(8)), openAgeFile), [], `size ${size}`);
  }
});

test("age file with several chunks: a covering sample", async () => {
  const data = random(2 * 65_536 + 50), chunk = 65_536 + 16;
  const blob = await collect(encryptAge(bytesSource(data), PW, { logN: 1 }));
  assert.deepEqual(await openAgeFile(blob), data);
  const start = blob.length - (data.length + 3 * 16);
  const positions = sample(blob.length, [start - 16, ...range(3).flatMap((i) => [start + i * chunk, start + (i + 1) * chunk - 16])].filter((e) => e < blob.length), 4001);
  assert.deepEqual(await survivors(damaged(blob, positions), openAgeFile), []);
});

test("chunks moved, dropped, repeated or taken from another file", async () => {
  const seal: Record<string, [(d: Bytes) => Promise<Bytes>, (b: Bytes) => Promise<Bytes>, number]> = {
    FKF2: [(d) => collect(encryptStream(bytesSource(d), "a", PW, { kdf: KDF, chunkSize: 4096 })), openFile, 4096],
    age: [(d) => collect(encryptAge(bytesSource(d), PW, { logN: 1 })), openAgeFile, 65_536],
  };
  for (const [name, [make, open, size]] of Object.entries(seal)) {
    const n = 4, a = await make(random(n * size)), b = await make(random(n * size));
    const chunk = size + 16, start = a.length - n * chunk;
    const part = (f: Bytes, i: number): Bytes => f.slice(start + i * chunk, start + (i + 1) * chunk);
    const build = (...parts: Bytes[]): Bytes => new Uint8Array(Buffer.concat([a.slice(0, start), ...parts]));
    const own = range(n).map((i) => part(a, i));
    assert.equal((await open(build(...own))).length, n * size);
    const copies: [string, Bytes][] = [];
    for (const i of range(n)) {
      copies.push([`${name}: without ${i}`, build(...own.filter((_, j) => j !== i))]);
      copies.push([`${name}: ${i} twice`, build(...own.flatMap((c, j) => (j === i ? [c, c] : [c])))]);
      copies.push([`${name}: ${i} from another file`, build(...own.map((c, j) => (j === i ? part(b, i) : c)))]);
      for (const k of range(i)) copies.push([`${name}: ${i} and ${k} swapped`, build(...own.map((c, j) => (j === i ? own[k]! : j === k ? own[i]! : c)))]);
    }
    assert.deepEqual(await survivors(copies, open), []);
  }
});

test("a token whose header or payload is JSON but not an object is refused with a clear message", async () => {
  const { decodeJwt, verifyJwt } = await import("../src/core.ts");
  const part = (s: string): string => Buffer.from(s).toString("base64url");
  for (const [h, p, what] of [["null", "{}", "header"], ["1", "{}", "header"], ['{"alg":"HS256"}', "null", "payload"]] as const) {
    assert.throws(() => decodeJwt(`${part(h)}.${part(p)}.`), new RegExp(`^Error: ${what} is not valid`));
    await assert.rejects(verifyJwt(`${part(h)}.${part(p)}.AAAA`, "x"), new RegExp(`${what} is not valid`));
  }
  await assert.rejects(verifyJwt(`${part('{"alg":"HS256"}')}.${part("{}")}.AAAA`, '{"keys":[null]}'), /not a key/);
});
