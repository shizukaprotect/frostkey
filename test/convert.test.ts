import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { toBase32 } from "../src/base32.ts";
import { asText, decode, fileKind, guess, toUrl, type Encoding } from "../src/convert.ts";
import { uuid7 } from "../src/random.ts";

const spelled = (r: { bytes?: Uint8Array }): string | null => (r.bytes ? asText(r.bytes) : null);

test("the guess finds encodings of text", () => {
  for (const text of ["Merhaba dünya!", "{\"a\": 1}", "https://example.com/?a=b&c=d", "ş", "line one\nline two ❄"]) {
    const b = Buffer.from(text);
    for (const [kind, form] of [["base64", b.toString("base64")], ["base64", b.toString("base64url")], ["hex", b.toString("hex")], ["url", toUrl(b)]] as const) {
      if (form.length < 6 && kind !== "url") continue; // too short to tell
      const r = guess(form);
      assert.equal(r.kind, kind, `${form} is ${r.kind}`);
      assert.equal(spelled(r), text);
    }
    if (b.length > 4) assert.equal(guess(toBase32(b)).kind, "base32", toBase32(b));
  }
  assert.equal(spelled(guess("48 65 6c 6c 6f")), "Hello");
  assert.equal(spelled(guess("0x48656c6c6f")), "Hello");
});

test("ordinary text stays text", () => {
  for (const s of ["password", "Merhaba", "test", "deadline", "Parola123", "HELLO", "NEW YORK", "a.b.c", "www.example.com", "50% off", "100%", "2026", "05321234567", "5336 7421 6543 2176",
    "kar-elma-gemi", "decade", "facade", "Shizuka-Protect-2026!", "Bu bir deneme metni", "README", "ABCDEFGH", "src/app.ts", "ada@example.com", "a", "", "%", "2026-02-31"]) {
    assert.equal(guess(s).kind, "text", s);
  }
});

test("times", () => {
  for (const [s, iso] of [["1700000000", "2023-11-14T22:13:20.000Z"], ["1700000000123", "2023-11-14T22:13:20.123Z"], ["2026-12-28", "2026-12-28T00:00:00.000Z"],
    ["2026-12-28T10:00:00+03:00", "2026-12-28T07:00:00.000Z"], ["2026-12-28 10:00:00 +0300", "2026-12-28T07:00:00.000Z"], ["2024-02-29T23:59Z", "2024-02-29T23:59:00.000Z"]] as const) {
    const r = guess(s);
    assert.equal(r.kind, "time", s);
    assert.equal(new Date(r.time!).toISOString(), iso);
  }
  assert.equal(guess(uuid7(1_700_000_000_123)).time, 1_700_000_000_123);
  // RFC 9562 appendix A: the same moment in versions 1 and 6
  const moment = Date.parse("2022-02-22T19:22:22Z");
  assert.equal(guess("C232AB00-9414-11EC-B3C8-9F6BDECED846").time, moment);
  assert.equal(guess("1EC9414C-232A-6B00-B3C8-9F6BDECED846").time, moment);
  assert.equal(guess("550e8400-e29b-41d4-a716-446655440000").detail, "4");
});

test("other things FrostKey knows", () => {
  for (const name of ["md5", "sha1", "sha256", "sha512"]) {
    const r = guess(createHash(name).update("x").digest("hex"));
    assert.equal(r.kind, "hex");
    assert.equal(r.detail!.replace("-", "").toLowerCase(), name);
  }
  assert.equal(guess("eyJhbGciOiJIUzI1NiJ9.e30.abc").kind, "jwt");
  assert.equal(guess("otpauth://totp/a?secret=MZXW6").kind, "otp");
  assert.equal(guess("FK2.abc").kind, "encrypt");
  assert.equal(guess("-----BEGIN PUBLIC KEY-----\nMCow").kind, "key");
  assert.equal(guess("untrusted comment: x\nRW").kind, "sign");
  const png = guess("iVBORw0KGgoAAAANSUhEUg==");
  assert.equal(png.kind, "base64");
  assert.equal(fileKind(png.bytes!), "PNG");
});

test("every encoding gives the bytes back", () => {
  for (let i = 0; i < 300; i++) {
    const b = new Uint8Array(randomBytes(i % 70));
    for (const [kind, form] of [["base64", Buffer.from(b).toString("base64")], ["base64", Buffer.from(b).toString("base64url")], ["base32", toBase32(b, true)], ["hex", Buffer.from(b).toString("hex")]] as [Encoding, string][]) {
      assert.deepEqual(decode(form, kind), b, form);
    }
  }
  assert.equal(toUrl(new TextEncoder().encode("a b&ş~")), "a%20b%26%C5%9F~");
  assert.equal(asText(decode("a%20b+%C5%9F", "url")), "a b ş");
  for (const [bad, kind] of [["abc=", "hex"], ["a", "base64"], ["ab+-", "base64"], ["abc===", "base64"], ["%C5", "url"], ["189", "base32"]] as [string, Encoding][]) assert.throws(() => decode(bad, kind), /this is not valid/, bad);
});

test("dictionary words are not taken for something else", async () => {
  for (const file of ["en", "tr"]) {
    const { default: words } = await import(`../src/wordlists/${file}.ts`) as { default: string[] };
    const wrong = words.flatMap((w) => [w, w.toUpperCase(), w[0]!.toUpperCase() + w.slice(1)]).filter((w) => guess(w).kind !== "text");
    assert.deepEqual(wrong, []);
  }
});
