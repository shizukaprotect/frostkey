import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isPrivateKey, recognise } from "../src/any.ts";

const fixture = (file: string): Record<string, string> => JSON.parse(readFileSync(new URL(`./fixtures/${file}.json`, import.meta.url), "utf8")) as Record<string, string>;
const from = (b64: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(b64, "base64"));
const text = (s: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(s));

test("files are recognised by what is in them, whatever their name", () => {
  for (const b of Object.values(fixture("photos"))) assert.equal(recognise(from(b), "a.txt"), "image");
  for (const b of Object.values(fixture("docs"))) assert.equal(recognise(from(b), "a.jpg"), "document");
  for (const name of ["v3", "v4"]) assert.equal(recognise(from(fixture("vaults")[name]!)), "vault");
  assert.equal(recognise(text(fixture("certs")["chain"]!), "a"), "certificate");
  for (const [s, kind, name] of [["FKF2....", "locked", ""], ["age-encryption.org/v1\n", "locked", ""], ["MZ\u0090\0", "program", "foto.jpg"], ["echo 1", "program", "a.bat"], ["echo 1", "text", "a.txt"], ["merhaba ❄", "text", ""], ["", "other", ""], ["\0\u0001", "other", ""],
    [`-----BEGIN ${"OPENSSH"} PRIVATE KEY-----\n`, "private-key", ""], ["untrusted comment: signature\nRU\ntrusted comment: x\nab", "signature", ""], ["{\\rtf1}", "document", ""], ["PK\u0003\u0004broken", "other", ""], ["....ftypheic....", "picture", ""]] as const) {
    assert.equal(recognise(text(s), name), kind, s.slice(0, 20));
  }
});

test("private keys are noticed, public ones are not taken for them", () => {
  for (const s of [`-----BEGIN ${"PRIVATE"} KEY-----`, `-----BEGIN PGP ${"PRIVATE"} KEY BLOCK-----`, "PuTTY-User-Key-File-3: ssh-ed25519", `${"AGE-SECRET"}-KEY-1ABC`, "untrusted comment: minisign encrypted secret key"]) assert.ok(isPrivateKey(s), s);
  for (const s of ["-----BEGIN PUBLIC KEY-----", "untrusted comment: minisign public key 1", "age1abc", "my private key"]) assert.ok(!isPrivateKey(s), s);
});
