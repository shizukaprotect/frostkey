import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { streamCipher } from "../src/streams.ts";
import { openVault, parseXml, type VaultEntry } from "../src/vault.ts";

// Vaults made by a separate program written for this test (Python, pyca/cryptography), all with the same content.
const all = JSON.parse(readFileSync(new URL("./fixtures/vaults.json", import.meta.url), "utf8")) as Record<string, string>;
const load = (name: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(all[name]!, "base64"));
const PASS = ["çok", "gizli"].join(" ");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

function checkContent(entries: VaultEntry[]): void {
  const by = (title: string): VaultEntry => entries.find((e) => e.title === title)!;
  assert.deepEqual(entries.map((e) => e.title), ["Banka & Co", "Posta", "Kopya", "Kod", "Silinmiş"], "without the history");
  const bank = by("Banka & Co");
  assert.equal(bank.password, `g<z&l ❄ ${"x".repeat(70)}`);
  assert.deepEqual([bank.user, bank.url, bank.notes, bank.path, bank.expired], ["ada", "https://banka.example/", "iki\nsatır", [], false]);
  assert.deepEqual(bank.fields, [{ name: "PIN", value: "4711", secret: true }, { name: "Renk", value: "mavi", secret: false }]);
  assert.deepEqual(bank.files.map((f) => [f.name, new TextDecoder().decode(f.data)]), [["ş.txt", "ek dosya".repeat(50)]]);
  assert.deepEqual([by("Posta").expired, by("Posta").path, by("Posta").otp], [true, ["İş"], "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"]);
  assert.equal(by("Kopya").password, bank.password, "a reference");
  assert.equal(by("Kod").otp, "otpauth://totp/Kod?secret=GEZDGNBVGY3TQOJQ&digits=8");
  assert.deepEqual(entries.map((e) => e.binned), [false, false, false, false, true]);
}

test("ChaCha20 as in RFC 8439 2.4.2, Salsa20 as in the eSTREAM set 1 vector 0", () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i), text = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const c = streamCipher("chacha20", key, Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0]));
  c(new Uint8Array(64)); // the example starts with block 1
  assert.ok(hex(c(text)).startsWith("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"));
  const first = new Uint8Array(32);
  first[0] = 0x80;
  assert.ok(hex(streamCipher("salsa20", first, new Uint8Array(8))(new Uint8Array(64))).startsWith("e3be8fdd8beca2e3ea8ef9475b29a6e7003951e1097a5c38d23b7a5fad9f6844"));
  const whole = streamCipher("salsa20", key, new Uint8Array(8))(new Uint8Array(300)), parts = streamCipher("salsa20", key, new Uint8Array(8));
  assert.equal(hex(whole), [7, 64, 100, 129].map((n) => hex(parts(new Uint8Array(n)))).join(""));
});

test("opens versions 3 and 4 with every cipher and key derivation", async () => {
  for (const name of ["v4", "v4_chacha", "v4_aeskdf", "v3", "v3_plain"]) {
    const v = await openVault(load(name), PASS);
    assert.deepEqual([v.name, v.version], ["Deneme", name.startsWith("v4") ? "4.1" : "3.1"]);
    checkContent(v.entries);
    await assert.rejects(openVault(load(name), "Çok gizli"), /wrong password/, name);
  }
});

test("key files of every kind", async () => {
  for (const kind of ["kf1", "kf2", "raw"]) checkContent((await openVault(load("keyed"), PASS, load(kind))).entries);
  checkContent((await openVault(load("keyed"), PASS, new Uint8Array(Buffer.from(hex(load("raw")))))).entries);
  checkContent((await openVault(load("keyonly"), "", load("kf2"))).entries);
  checkContent((await openVault(load("foreign"), PASS, new Uint8Array(Buffer.from("any file")))).entries);
  await assert.rejects(openVault(load("keyed"), PASS), /wrong password/);
  const bad = Buffer.from(load("kf2")).toString().replace(/Hash="."/, 'Hash="').replace(/Hash="(.)/, (_, c: string) => `Hash="${c === "0" ? "1" : "0"}`);
  await assert.rejects(openVault(load("keyed"), PASS, new Uint8Array(Buffer.from(bad))), /key file is damaged/);
});

test("a changed or cut vault is refused, never shown in part", async () => {
  for (const name of ["v4_aeskdf", "v3"]) {
    const file = load(name);
    for (let i = 0; i < file.length; i += Math.max(1, Math.floor(file.length / 150))) {
      const b = file.slice();
      b[i]! ^= 1;
      try {
        checkContent((await openVault(b, PASS)).entries); // version 3 does not protect its header
        assert.equal(name, "v3");
      } catch (e) { assert.match((e as Error).message, /damaged|wrong|not a KeePass|does not know|strictly/, String(i)); }
      await assert.rejects(openVault(file.slice(0, i), PASS), /damaged|not a KeePass|wrong/);
    }
  }
  await assert.rejects(openVault(load("v4"), ""), /password is required/);
  await assert.rejects(openVault(new Uint8Array(20), "a"), /not a KeePass/);
});

test("the XML reader takes no document types and no broken nesting", () => {
  assert.equal(parseXml("<a>x&amp;&#65;&#x42;&no;<b/></a>").children[0]!.text, "x&AB&no;");
  for (const bad of ["<a><b></a></b>", "<a>", "<!DOCTYPE a [<!ENTITY b 'c'>]><a/>", "</a>", "<a", "< >"]) assert.throws(() => parseXml(bad), /damaged/, bad);
});

const cli = (args: string[], input: string): { ok: boolean; out: string } => {
  const r = spawnSync("keepassxc-cli", args, { input, encoding: "utf8", timeout: 120_000, env: { ...process.env, QT_QPA_PLATFORM: "offscreen", LC_ALL: "C.UTF-8" } });
  return { ok: r.status === 0, out: `${r.stdout ?? ""}${r.status === 0 ? "" : r.stderr ?? r.error}` };
};
const hasCli = spawnSync("keepassxc-cli", ["--version"], { env: { ...process.env, QT_QPA_PLATFORM: "offscreen" } }).status === 0;

test("KeePassXC opens the vaults of this test, and we open the ones it makes", { skip: !hasCli && !process.env.CI && "KeePassXC is not installed" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "vault-")), at = (name: string): string => join(dir, name);
  for (const name of ["v4", "v4_chacha", "v3"]) {
    writeFileSync(at(`${name}.kdbx`), load(name));
    const shown = cli(["show", "-q", "-s", "-a", "Password", at(`${name}.kdbx`), "Banka & Co"], `${PASS}\n`);
    assert.ok(shown.ok, `${name}: ${shown.out}`);
    assert.equal(shown.out.trim(), `g<z&l ❄ ${"x".repeat(70)}`);
  }
  const made = cli(["db-create", "-q", "-p", at("theirs.kdbx")], `${PASS}\n${PASS}\n`);
  assert.ok(made.ok, made.out);
  assert.ok(cli(["mkdir", "-q", at("theirs.kdbx"), "Grup"], `${PASS}\n`).ok);
  const added = cli(["add", "-q", "-u", "ada", "--url", "https://example.com", "-g", "-L", "40", at("theirs.kdbx"), "Grup/Kayıt"], `${PASS}\n`);
  assert.ok(added.ok, added.out);
  const v = await openVault(new Uint8Array(readFileSync(at("theirs.kdbx"))), PASS), entry = v.entries[0]!;
  assert.deepEqual([v.entries.length, entry.title, entry.user, entry.url, entry.path], [1, "Kayıt", "ada", "https://example.com", ["Grup"]]);
  assert.equal(entry.password.length, 40);
  assert.equal(entry.password, cli(["show", "-q", "-s", "-a", "Password", at("theirs.kdbx"), "Grup/Kayıt"], `${PASS}\n`).out.trim());
});
