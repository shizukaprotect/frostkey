import { test } from "node:test";
import assert from "node:assert/strict";
import { findLeaks, GUESSED, redact, scanLine, tokenChecksum } from "../src/leak.ts";
import rules from "../src/leak-rules.ts";

// Nothing that looks like a key is written here: other scanners would report this file.
let seed = 11;
const random = (n: number, letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"): string =>
  Array.from({ length: n }, () => { seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648; return letters[(seed >> 8) % letters.length]!; }).join("");
const ids = (line: string, file = ""): string[] => scanLine(line, file).map((h) => h.rule);

test("keys with a known form", () => {
  const body = random(30);
  assert.deepEqual(ids(`x ${"ghp"}_${body}${tokenChecksum(body)}`), ["github-pat"]);
  assert.deepEqual(ids(`x ${"ghp"}_${body}${random(6)}`), [], "a wrong checksum is a made-up token");
  assert.deepEqual(ids(`a = ${"AK" + "IA"}${random(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")}`), ["aws-access-key-id"]);
  assert.deepEqual(ids(`${"dop"}_v1_${random(64, "0123456789abcdef")}`), ["digitalocean-pat"]);
  assert.deepEqual(ids(`url: postgres://bob:${random(12)}@db.host.io/x`), ["url-credentials"]);
  assert.deepEqual(ids(`url: postgres://bob:${random(12)}@localhost/x`), []);
  assert.deepEqual(ids(`Authorization: Basic ${btoa(`bob:${random(10)}`)}`), ["basic-auth-header"]);
  assert.equal(new Set(rules.map((r) => r.id)).size, rules.length);
});

test("the classifier: chosen passwords yes, examples and references no", () => {
  assert.deepEqual(ids(`db_password = "${random(6)}!${random(6)}#9"`, "settings.py"), [GUESSED]);
  for (const line of ['password = "changeme"', "password = os.environ['DB_PASSWORD']", 'token: "${TOKEN}"', "const key = getKey(name)", "the key to the token is a secret", 'secret: "example-secret-value"', "author: Ada Lovelace"]) assert.deepEqual(ids(line, "a.py"), [], line);
});

test("places are right after letters of more than one byte, and in long lines", () => {
  const value = `${random(8)}!${random(6)}`;
  for (const before of ["", "şifre ❄😀 ", `${"var a=1;".repeat(300)}`]) {
    const line = `${before}password="${value}"`, [hit] = scanLine(line, "a.js");
    assert.equal(line.slice(hit!.start, hit!.start + hit!.value.length), value);
  }
  const body = random(30), long = "x;".repeat(9000), line = `${long} ${"ghp"}_${body}${tokenChecksum(body)} ${long}`;
  assert.equal(scanLine(line)[0]!.start, long.length + 1);
});

test("the blacked out copy", async () => {
  const pem = `-----BEGIN ${"PRIVATE"} KEY-----\n${random(64)}\n${random(40)}==\n-----END ${"PRIVATE"} KEY-----`, value = random(24);
  const text = `a\r\napi_key: ${value}\r\n${pem}\r\nagain ${value}\r\nend`;
  const leaks = await findLeaks(text, "a.yml");
  assert.deepEqual(leaks.map((l) => l.line), [2, 3]);
  assert.equal(redact(text, leaks, "[x]"), "a\r\napi_key: [x]\r\n[x]\r\nagain [x]\r\nend");
  const cut = `-----BEGIN ${"PRIVATE"} KEY-----\n${random(64)}\n${random(64)}\n`;
  assert.equal(redact(cut, await findLeaks(cut), "[x]").trim(), "[x]", "a key without its end is hidden too");
  assert.equal(redact("plain", [], "[x]"), "plain");
  assert.deepEqual(await findLeaks(""), []);
});

test("no line keeps it busy for long", () => {
  for (const line of ["curl ".repeat(3000), "grant password ".repeat(1500), "a.".repeat(5000) + "://", "key".repeat(4000), "password=".repeat(2000), "aws secret ".repeat(2000), "create user ".repeat(1500), "auth\"" + " ".repeat(20_000)]) {
    const start = performance.now();
    scanLine(line, "a.js");
    assert.ok(performance.now() - start < 4000, `${line.slice(0, 12)} ${performance.now() - start}`);
  }
});
