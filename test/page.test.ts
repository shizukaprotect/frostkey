import { test } from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, createHash, pbkdf2Sync } from "node:crypto";
import { lockedPage, PAGE_ROUNDS } from "../src/page.ts";

const WORDS = { lang: "en", title: "A & <b>", intro: "i", password: "p", open: "o", working: "w", wrong: "x", save: "s", old: "u", hint: 'h"' };
/** Opens the page with Node's own functions instead of the page's script. */
function unlock(html: string, password: string): Buffer {
  const [, rounds, data] = /id="d" data-rounds="(\d+)"[^>]*>([A-Za-z0-9+/=]+)<\/script>/.exec(html)!;
  const all = Buffer.from(data!, "base64"), key = pbkdf2Sync(password, all.subarray(0, 16), Number(rounds), 32, "sha256");
  const d = createDecipheriv("aes-256-gcm", key, all.subarray(16, 28));
  d.setAAD(Buffer.from(`FrostKey page 1 ${rounds}`));
  d.setAuthTag(all.subarray(-16));
  return Buffer.concat([d.update(all.subarray(28, -16)), d.final()]);
}

test("what goes in comes out, with the right password only", async () => {
  const data = Uint8Array.from({ length: 9000 }, (_, i) => i * 3);
  const html = await lockedPage({ note: "not ❄", file: { name: "ş.bin", type: "", data } }, "uzun parola", WORDS, 1000);
  const plain = unlock(html, "uzun parola"), n = plain.readUInt32BE(0);
  assert.deepEqual(JSON.parse(plain.subarray(4, 4 + n).toString()), { note: "not ❄", name: "ş.bin", type: "", size: 9000 });
  assert.deepEqual(new Uint8Array(plain.subarray(4 + n, 4 + n + 9000)), data);
  assert.equal(plain.length % 4096, 0);
  assert.throws(() => unlock(html, "uzun Parola"));
  assert.throws(() => unlock(html.replace('data-rounds="1000"', 'data-rounds="1001"'), "uzun parola"));
});

test("the page allows only its own script and style, and shows titles as text", async () => {
  const html = await lockedPage({ note: "a" }, "12345678", WORDS, 1000);
  const script = /<script>([\s\S]*?)<\/script>/.exec(html)![1]!, style = /<style>([\s\S]*?)<\/style>/.exec(html)![1]!;
  for (const [name, text] of [["script-src", script], ["style-src", style]] as const) assert.ok(html.includes(`${name} 'sha256-${createHash("sha256").update(text).digest("base64")}'`), name);
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes("<h1>A &#38; &#60;b&#62;</h1>") && html.includes("h&#34;"));
  assert.ok(PAGE_ROUNDS >= 600_000);
});

test("what cannot be locked is refused", async () => {
  await assert.rejects(lockedPage({ note: " " }, "12345678", WORDS), /write a note/);
  await assert.rejects(lockedPage({ note: "a" }, "", WORDS), /password is required/);
  await assert.rejects(lockedPage({ note: "a" }, "1234567", WORDS), /at least 8/);
});
