import { test } from "node:test";
import assert from "node:assert/strict";
import {
  digest, encryptText, decryptText, generatePassword, analyzePassword,
  crackTime, decodeJwt, CHARSETS, toBase64,
  encryptFile, decryptFile, isEncryptedFile, safeFileName, randomIndex,
  pwnedRange, pwnedCount, countInRange, crackTimeParts, type Fetcher,
} from "../src/core.ts";

const FAST = 1_000; // keep PBKDF2 cheap in tests
const FILE_ITER = 100_000; // lowest count decryptFile accepts

test("digest matches known SHA vectors", async () => {
  assert.equal(await digest("SHA-256", "abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(await digest("SHA-1", ""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
  await assert.rejects(digest("MD5", "x"), /unsupported/);
});

const PB = { id: "pbkdf2", iterations: 100_000 } as const; // cheapest settings decryption accepts

/** Builds a legacy FK1 payload the way FrostKey 1.0/1.1 did, to prove it still decrypts. */
async function legacyFk1(text: string, password: string, iterations: number): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text)));
  return `FK1.${Buffer.concat([salt, iv, ct]).toString("base64")}`;
}

test("encrypt/decrypt round trip, with unicode", async () => {
  const msg = "Gizli mesaj — şifreli ❄️";
  const p = await encryptText(msg, "correct horse", PB);
  assert.match(p, /^FK2\./);
  assert.equal(await decryptText(p, "correct horse"), msg);
});

test("Argon2id is the default and is recorded in the payload", async () => {
  const p = await encryptText("argon", "pw", { id: "argon2id", m: 8192, t: 1, p: 1 });
  const header = Buffer.from(p.slice(4), "base64");
  assert.equal(header[0], 2); // kdf id: argon2id
  assert.equal(await decryptText(p, "pw"), "argon");
});

test("legacy FK1 payloads still decrypt", async () => {
  assert.equal(await decryptText(await legacyFk1("eski", "pw", 1_000), "pw", 1_000), "eski");
});

test("every encryption uses a fresh salt and IV", async () => {
  const a = await encryptText("same", "pw", PB);
  const b = await encryptText("same", "pw", PB);
  assert.notEqual(a, b);
});

test("wrong password, tampering and swapped settings are rejected", async () => {
  const p = await encryptText("secret", "pw", PB);
  await assert.rejects(decryptText(p, "nope"), /wrong password/);
  const body = Buffer.from(p.slice(4), "base64");
  const flipped = Buffer.from(body); flipped[flipped.length - 1]! ^= 1;
  await assert.rejects(decryptText(`FK2.${flipped.toString("base64")}`, "pw"), /tampered/);
  const moreIter = Buffer.from(body); moreIter.writeUInt32BE(100_001, 1); // header is authenticated
  await assert.rejects(decryptText(`FK2.${moreIter.toString("base64")}`, "pw"), /tampered/);
  const huge = Buffer.from(body); huge[0] = 2; huge.writeUInt32BE(0xffffffff, 1); // absurd Argon2 memory
  await assert.rejects(decryptText(`FK2.${huge.toString("base64")}`, "pw"), /unsupported/);
  await assert.rejects(decryptText("hello", "pw"), /not a FrostKey/);
  await assert.rejects(decryptText(`FK1.${toBase64(new Uint8Array(10))}`, "pw"), /truncated/);
  await assert.rejects(decryptText(`FK2.${toBase64(new Uint8Array(20))}`, "pw"), /truncated/);
});

test("generated passwords honour length and include every set", () => {
  for (let i = 0; i < 200; i++) {
    const pw = generatePassword(16);
    assert.equal(pw.length, 16);
    for (const set of Object.values(CHARSETS)) assert.ok([...pw].some((c) => set.includes(c)), pw);
  }
  assert.match(generatePassword(8, ["digits"]), /^\d{8}$/);
  assert.throws(() => generatePassword(10, []), /at least one/);
});

test("strength analysis ranks passwords sensibly", () => {
  assert.equal(analyzePassword("password").score, 0);
  assert.equal(analyzePassword("aaaa1234").score, 0);
  assert.ok(analyzePassword("Tr0ub4dor&3").score <= 1); // xkcd 936: about 28 bits
  assert.equal(analyzePassword(generatePassword(24)).score, 4);
  assert.equal(analyzePassword("").label, "empty");
});

test("crack time formatting", () => {
  assert.equal(crackTime(10), "instant");
  assert.equal(crackTime(200), "centuries+");
  assert.match(crackTime(50), /hours|minutes|days/);
});

test("JWT decoding and warnings", () => {
  const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const t = `${b64u({ alg: "none", typ: "JWT" })}.${b64u({ sub: "42", exp: 1 })}.`;
  const r = decodeJwt(t);
  assert.equal(r.payload.sub, "42");
  assert.ok(r.warnings.some((w) => w.includes("unsigned")));
  assert.ok(r.warnings.some((w) => w.includes("expired")));
  assert.throws(() => decodeJwt("a.b"), /three/);
});

test("file encryption round trip keeps bytes and name", async () => {
  const data = crypto.getRandomValues(new Uint8Array(60_000));
  const enc = await encryptFile(data, "rapor ❄.pdf", "pw", FILE_ITER);
  assert.ok(isEncryptedFile(enc));
  const out = await decryptFile(enc, "pw");
  assert.equal(out.name, "rapor ❄.pdf");
  assert.deepEqual(out.data, data);
});

test("empty files work too", async () => {
  const out = await decryptFile(await encryptFile(new Uint8Array(0), "empty.txt", "pw", FILE_ITER), "pw");
  assert.equal(out.data.length, 0);
});

test("file decryption rejects wrong password, tampering and bad headers", async () => {
  const enc = await encryptFile(new Uint8Array([1, 2, 3]), "a.bin", "pw", FILE_ITER);
  await assert.rejects(decryptFile(enc, "nope"), /wrong password/);
  const flipped = enc.slice(); flipped[flipped.length - 1]! ^= 1;
  await assert.rejects(decryptFile(flipped, "pw"), /tampered/);
  const otherSalt = enc.slice(); otherSalt[10]! ^= 1; // header is authenticated
  await assert.rejects(decryptFile(otherSalt, "pw"), /tampered/);
  const hugeIter = enc.slice(); new DataView(hugeIter.buffer).setUint32(4, 0xffffffff);
  await assert.rejects(decryptFile(hugeIter, "pw"), /unsupported/);
  await assert.rejects(decryptFile(new Uint8Array([1, 2, 3, 4]), "pw"), /not a FrostKey file/);
});

test("file names are sanitised", () => {
  assert.equal(safeFileName("../../etc/passwd"), "passwd");
  assert.equal(safeFileName("C:\\Users\\a\\b<c>.txt"), "b_c_.txt");
  assert.equal(safeFileName(".."), "file");
  assert.ok(new TextEncoder().encode(safeFileName("ş".repeat(500))).length <= 200);
});

test("randomIndex stays in range and validates input", () => {
  for (let i = 0; i < 1000; i++) { const v = randomIndex(7); assert.ok(v >= 0 && v < 7); }
  assert.throws(() => randomIndex(0), RangeError);
});

test("breach check sends only a 5-char prefix and matches locally", async () => {
  // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
  const { prefix, suffix } = await pwnedRange("password");
  assert.equal(prefix, "5BAA6");
  assert.equal(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
  let seen = "";
  const fake: Fetcher = async (url, init) => {
    seen = url;
    assert.equal((init.headers as Record<string, string>)["Add-Padding"], "true");
    return { ok: true, status: 200, text: async () => "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\nFFFF:0" };
  };
  assert.equal(await pwnedCount("password", fake), 9659365);
  assert.equal(seen, "https://api.pwnedpasswords.com/range/5BAA6");
  assert.ok(!seen.includes(suffix));
  assert.equal(countInRange("ABC:5\nDEF:0", "def"), 0);
  const down: Fetcher = async () => ({ ok: false, status: 503, text: async () => "" });
  await assert.rejects(pwnedCount("x", down), /503/);
});

test("language-neutral codes match the English text", () => {
  const r = analyzePassword("password1234");
  assert.equal(r.codes.length, r.notes.length);
  assert.ok(r.codes.includes("common") && r.codes.includes("sequence"));
  assert.deepEqual(crackTimeParts(10), { value: 0, unit: "instant" });
  assert.deepEqual(crackTimeParts(200), { value: 0, unit: "centuries" });
  assert.equal(crackTimeParts(62.1).unit, "years");
  const b64u = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const j = decodeJwt(`${b64u({ alg: "HS256" })}.${b64u({})}.x`);
  assert.deepEqual(j.issues, [{ code: "hmac", alg: "HS256" }, { code: "no-exp" }]);
});
