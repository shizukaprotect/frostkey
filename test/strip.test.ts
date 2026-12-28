import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { cleanImage, imageKind } from "../src/strip.ts";

// Small pictures made for this test. Each one hides the word SECRET in every place its format offers, lies on its side
// (orientation 6) where the format can say so, and has something attached after its end.
const photos = JSON.parse(readFileSync(new URL("./fixtures/photos.json", import.meta.url), "utf8")) as Record<string, string>;
const load = (kind: string): Uint8Array => new Uint8Array(Buffer.from(photos[kind]!, "base64"));

test("nothing private is left, and it says what was there", () => {
  for (const kind of ["jpg", "png", "webp", "gif"]) {
    const input = load(kind);
    assert.ok(Buffer.from(input).includes("SECRET"));
    const { kind: read, data, found } = cleanImage(input);
    assert.equal(read, kind);
    assert.ok(!Buffer.from(data).includes("SECRET"), kind);
    assert.deepEqual([...found].sort(), kind === "gif" ? ["attached", "other"] : ["attached", "date", "device", "other", "place"], kind);
    const again = cleanImage(data);
    assert.equal(again.found.size, 0, `${kind}: a clean image has nothing to report`);
    assert.deepEqual(again.data, data);
  }
});

test("the orientation stays", () => {
  const only = Buffer.from([0x4d, 0x4d, 0, 42, 0, 0, 0, 8, 0, 1, 1, 0x12, 0, 3, 0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0]);
  for (const kind of ["jpg", "png", "webp"]) assert.ok(Buffer.from(cleanImage(load(kind)).data).includes(only), kind);
});

test("cut or unknown files are refused, never called clean", () => {
  for (const kind of ["jpg", "png", "webp", "gif"]) {
    const input = load(kind), end = input.length - 6 - (kind === "webp" ? 1 : kind === "gif" ? 1 : 2);
    for (let n = 14; n < end; n += 7) assert.throws(() => cleanImage(input.subarray(0, n)), /damaged|only JPEG/, `${kind} ${n}`);
  }
  for (const text of ["", "RIFF", "GIF8", "....ftypheic", "<svg/>"]) {
    assert.equal(imageKind(Buffer.from(text)), null);
    assert.throws(() => cleanImage(Buffer.from(text)), /only JPEG/);
  }
});
