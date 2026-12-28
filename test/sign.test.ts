import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fromBase64, toBase64 } from "../src/bytes.ts";
import { bytesSource } from "../src/files.ts";
import { keyIdText, newSignKey, openPrivateKey, parsePublicKey, parseSignature, privateKeyFile, publicKeyFile, publicKeyLine, scryptCost, signFile, verifyFile } from "../src/sign.ts";

const bytes = (text: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(text);
const hasMinisign = spawnSync("minisign", ["-v"]).status !== null;
const run = (args: string[], input = ""): { ok: boolean; out: string } => {
  const r = spawnSync("minisign", args, { input, encoding: "utf8", timeout: 120_000 });
  return { ok: r.status === 0, out: `${r.stdout}${r.stderr}` };
};

test("a signature holds for its file, key and comment, and for nothing else", async () => {
  const k = await newSignKey(), other = await newSignKey();
  for (const size of [0, 1, 128, 4 * 1024 * 1024 + 1]) {
    const data = new Uint8Array(size).fill(9);
    assert.equal(await verifyFile(bytesSource(data), await signFile(bytesSource(data), k, "sürüm\t1"), k), "sürüm\t1");
  }
  const data = bytes("release"), text = await signFile(bytesSource(data), k, "version 1");
  const rejects = (d: string, s: string, key: typeof k, why: RegExp): Promise<void> => assert.rejects(verifyFile(bytesSource(bytes(d)), s, key), why);
  await rejects("Release", text, k, /does not match/);
  await rejects("release", text.replace("version 1", "version 2"), k, /comment of the signature/);
  await rejects("release", text, other, /another key/);
  await rejects("release", text, { ...other, id: k.id }, /does not match/);
  const lines = text.split("\n");
  for (const at of [0, 1, 20, 73]) {
    const b = fromBase64(lines[1]!);
    b[at]! ^= 1;
    await assert.rejects(verifyFile(bytesSource(data), text.replace(lines[1]!, toBase64(b)), k));
  }
  assert.equal(await verifyFile(bytesSource(data), text.replaceAll("\n", "\r\n"), k), "version 1");
  for (const bad of ["", lines.slice(0, 2).join("\n"), text + "more\n", text.replace("trusted comment: v", "comment: v")]) assert.throws(() => parseSignature(bad), /not a minisign signature/);
  await assert.rejects(signFile(bytesSource(data), k, "a\nb"), /one line/);
  await assert.rejects(signFile(bytesSource(data), k, "a".repeat(9000)), /too long/);
});

test("key files open with their password only", async () => {
  const k = await newSignKey();
  const file = await privateKeyFile(k, "parola", 10);
  assert.deepEqual(await openPrivateKey(file, "parola"), k);
  await assert.rejects(openPrivateKey(file, "Parola"), /wrong password/);
  await assert.rejects(openPrivateKey(file, ""), /password is required/);
  await assert.rejects(privateKeyFile(k, ""), /password is required/);
  await assert.rejects(openPrivateKey(publicKeyFile(k), "x"), /not a minisign private key/);
  for (const text of [publicKeyFile(k), publicKeyLine(k), ` ${publicKeyLine(k)}\n`]) assert.deepEqual(parsePublicKey(text), { id: k.id, key: k.key });
  assert.throws(() => parsePublicKey(file), /not a minisign public key/);
  assert.throws(() => parsePublicKey(" "), /enter the public key/);
  assert.throws(() => parsePublicKey(publicKeyLine({ id: k.id, key: new Uint8Array(32) })), /anyone can sign/);
  assert.equal(keyIdText(Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8])), "0807060504030201");
});

test("scrypt settings follow libsodium's limits", () => {
  assert.equal(scryptCost(33_554_432n, 1_073_741_824n), 20); // "sensitive", what minisign writes
  assert.equal(scryptCost(524_288n, 16_777_216n), 14); // "interactive"
  for (const n of [10, 17, 20]) assert.equal(scryptCost(32n << BigInt(n), 1024n << BigInt(n)), n);
  for (const [o, m] of [[1n << 40n, 1n << 40n], [33_554_432n, 1n << 24n], [0n, 0n]] as const) assert.throws(() => scryptCost(o, m), /unsupported/);
});

test("the minisign tool reads our keys and signatures, and we read its", { skip: !hasMinisign && !process.env.CI && "minisign is not installed" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sign-")), at = (name: string): string => join(dir, name);
  const data = Uint8Array.from({ length: 300_000 }, (_, i) => i * 7);
  writeFileSync(at("dosya.bin"), data);
  const k = await newSignKey();
  writeFileSync(at("k.pub"), publicKeyFile(k));
  writeFileSync(at("k.key"), await privateKeyFile(k, "çok gizli"));
  writeFileSync(at("ours.minisig"), await signFile(bytesSource(data), k, "timestamp:1\tfile:sürüm 1.bin\thashed"));
  const check = run(["-Vm", at("dosya.bin"), "-x", at("ours.minisig"), "-p", at("k.pub")]);
  assert.ok(check.ok, check.out);
  assert.match(check.out, /file:s/);
  assert.ok(run(["-Vm", at("dosya.bin"), "-x", at("ours.minisig"), "-P", publicKeyLine(k)]).ok);
  assert.ok(!run(["-Vm", at("k.pub"), "-x", at("ours.minisig"), "-p", at("k.pub")]).ok, "the tool must refuse another file");

  // our private key in the tool
  const signed = run(["-Sm", at("dosya.bin"), "-s", at("k.key"), "-x", at("tool.minisig"), "-t", "from the tool"], "çok gizli\n");
  assert.ok(signed.ok, signed.out);
  assert.equal(await verifyFile(bytesSource(data), readFileSync(at("tool.minisig"), "utf8"), k), "from the tool");

  // the tool's own keys: with a password (1 GiB of scrypt) and without
  for (const [name, args, password] of [["pw", [], "parola"], ["free", ["-W"], ""]] as const) {
    const made = run(["-G", ...args, "-p", at(`${name}.pub`), "-s", at(`${name}.key`)], password ? `${password}\n${password}\n` : "");
    assert.ok(made.ok, made.out);
    const theirs = parsePublicKey(readFileSync(at(`${name}.pub`), "utf8"));
    const opened = await openPrivateKey(readFileSync(at(`${name}.key`), "utf8"), password);
    assert.deepEqual({ id: opened.id, key: opened.key }, theirs);
    writeFileSync(at("mine.minisig"), await signFile(bytesSource(data), opened, "x"));
    const result = run(["-Vm", at("dosya.bin"), "-x", at("mine.minisig"), "-p", at(`${name}.pub`)]);
    assert.ok(result.ok, result.out);
  }
  // the older kind, over the file itself
  const old = run(["-S", "-l", "-m", at("dosya.bin"), "-s", at("free.key"), "-x", at("old.minisig"), "-t", "old"]);
  assert.ok(old.ok, old.out);
  const oldText = readFileSync(at("old.minisig"), "utf8");
  assert.equal(parseSignature(oldText).hashed, false);
  assert.equal(await verifyFile(bytesSource(data), oldText, parsePublicKey(readFileSync(at("free.pub"), "utf8"))), "old");
});
