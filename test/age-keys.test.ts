import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ageLockedWith, b64, encryptAge, openAge, type AgeSecret } from "../src/age.ts";
import { ageKeyPair, bech32, keyFile, newAgeKey, parseIdentities, parseRecipients, unbech32, x25519 } from "../src/age-keys.ts";
import { bytesSource } from "../src/files.ts";
import { concat } from "../src/bytes.ts";

type Bytes = Uint8Array<ArrayBuffer>;
const random = (n: number): Bytes => new Uint8Array(randomBytes(n));
const hex = (s: string): Bytes => new Uint8Array(Buffer.from(s, "hex"));

async function collect(gen: AsyncIterable<Uint8Array>): Promise<Bytes> {
  const parts: Uint8Array[] = [];
  for await (const p of gen) parts.push(p);
  return concat(...parts);
}
const enc = (data: Bytes, ...recipients: string[]): Promise<Bytes> =>
  collect(encryptAge(bytesSource(data), { recipients: parseRecipients(recipients.join("\n")) }));
const dec = async (file: Bytes, ...identities: string[]): Promise<Bytes> =>
  collect((await openAge(bytesSource(file), { identities: parseIdentities(identities.join("\n")) })).chunks());

test("Bech32 follows BIP 173", () => {
  for (const ok of ["A12UEL5L", "a12uel5l", "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w"]) assert.ok(unbech32(ok), ok);
  for (const bad of ["A12uEL5L", "a12uel5m", "pzry9x0s0muk", "1pzry9x0s0muk", "x1b4n0q5v", "li1dgmt3", "de1lg7wt\u00ff", "", "1", "age1"]) assert.equal(unbech32(bad), null, bad);
  for (const n of [0, 1, 2, 3, 4, 5, 32, 33]) {
    const data = random(n);
    assert.deepEqual(unbech32(bech32("age", data)), { prefix: "age", data });
  }
});

test("X25519 gives the answers of RFC 7748 and refuses points of tiny order", async () => {
  const alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const bob = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  const base = hex(`09${"00".repeat(31)}`);
  const alicePublic = await x25519(alice, base), bobPublic = await x25519(bob, base);
  assert.deepEqual(alicePublic, hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
  const shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
  assert.deepEqual(await x25519(alice, bobPublic), shared);
  assert.deepEqual(await x25519(bob, alicePublic), shared);
  for (const point of [new Uint8Array(32), hex(`01${"00".repeat(31)}`)]) await assert.rejects(x25519(alice, point), /broken/);
});

test("keys are read as age writes them, and mistakes are named", async () => {
  const pair = await newAgeKey();
  assert.match(pair.recipient, /^age1[a-z0-9]{58}$/);
  assert.match(pair.identity, /^AGE-SECRET-KEY-1[A-Z0-9]{58}$/);
  const secret = parseIdentities(`\r\n${keyFile(pair)}  \n`);
  assert.equal(secret.length, 1);
  assert.deepEqual(await ageKeyPair(secret[0]!), pair);
  assert.equal(parseRecipients(`${pair.recipient}\n# note\n${pair.recipient.toUpperCase()}\n`).length, 1, "the same key twice counts once");
  assert.throws(() => parseRecipients(pair.identity), /that is a private key/);
  assert.throws(() => parseIdentities(pair.recipient), /that is a public key/);
  const typo = pair.recipient.slice(0, -1) + (pair.recipient.endsWith("q") ? "p" : "q");
  assert.throws(() => parseRecipients(`${pair.recipient}\n${typo}`), /^Error: line 2 is not an age public key/);
  assert.throws(() => parseRecipients(bech32("age", random(31))), /line 1/);
  assert.throws(() => parseRecipients("ssh-ed25519 AAAA"), /line 1/);
  await assert.rejects(enc(random(1), "# nobody"), /public key is required/);
});

test("every recipient can open a file, nobody else can", async () => {
  const [a, b, c] = [await newAgeKey(), await newAgeKey(), await newAgeKey()];
  for (const n of [0, 1, 65536, 65537, 200_003]) {
    const data = random(n), file = await enc(data, a.recipient, b.recipient);
    assert.deepEqual(await dec(file, a.identity), data, String(n));
    assert.deepEqual(await dec(file, c.identity, b.identity), data, String(n));
    await assert.rejects(dec(file, c.identity), /none of these keys/);
  }
  const file = await enc(random(10), a.recipient);
  assert.equal(await ageLockedWith(bytesSource(file)), "keys");
  await assert.rejects(openAge(bytesSource(file), "a password"), /to a key, not a passphrase/);
  await assert.rejects(openAge(bytesSource(file), { identities: [] }), /private key is required/);
  const locked = await collect(encryptAge(bytesSource(random(10)), "pw", { logN: 4 }));
  assert.equal(await ageLockedWith(bytesSource(locked)), "passphrase");
  await assert.rejects(dec(locked, a.identity), /with a password, not a key/);
});

test("a changed byte or a missing end is refused", async () => {
  const pair = await newAgeKey();
  const secret: AgeSecret = { identities: parseIdentities(pair.identity) };
  const file = await enc(random(100), pair.recipient);
  const read = async (f: Bytes): Promise<Bytes> => collect((await openAge(bytesSource(f), secret)).chunks());
  for (let i = 0; i < file.length; i++) {
    const bad = file.slice();
    bad[i]! ^= 1;
    await assert.rejects(read(bad), Error, `byte ${i}`);
    await assert.rejects(read(file.slice(0, i)), Error, `first ${i} bytes`);
  }
});

test("malformed stanzas are refused and unknown ones skipped", async () => {
  const pair = await newAgeKey();
  const head = (stanzas: string): Bytes => new TextEncoder().encode(`age-encryption.org/v1\n${stanzas}--- ${b64(new Uint8Array(32))}\n${"x".repeat(40)}`);
  const share = b64(random(32)), body = b64(random(32));
  for (const bad of [`-> X25519\n${body}\n`, `-> X25519 ${share} extra\n${body}\n`, `-> X25519 ${b64(random(31))}\n${body}\n`,
    `-> X25519 ${share}\n${b64(random(31))}\n`, `-> X25519 ${b64(new Uint8Array(32))}\n${body}\n`]) {
    await assert.rejects(dec(head(bad), pair.identity), /malformed/, bad);
  }
  await assert.rejects(dec(head(`-> ssh-ed25519 abcd ${share}\n${body}\n`), pair.identity), /none of these keys/);
});

const hasAge = spawnSync("age", ["--version"]).status === 0;
test("keys and files are exchanged with the age CLI", { skip: !hasAge && "age CLI not installed" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "fk-age-keys-"));
  const at = (name: string): string => join(dir, name);
  const data = random(65536 * 2 + 777);
  writeFileSync(at("plain"), data);
  // a key of ours used by age, both ways
  const ours = await newAgeKey();
  writeFileSync(at("ours.txt"), keyFile(ours));
  assert.equal(execFileSync("age-keygen", ["-y", at("ours.txt")], { encoding: "utf8" }).trim(), ours.recipient);
  writeFileSync(at("ours.age"), await enc(data, (await newAgeKey()).recipient, ours.recipient));
  assert.deepEqual(new Uint8Array(execFileSync("age", ["-d", "-i", at("ours.txt"), at("ours.age")], { maxBuffer: 1 << 24 })), data);
  // a key of age's used by us
  execFileSync("age-keygen", ["-o", at("theirs.txt")], { stdio: "ignore" });
  const theirs = readFileSync(at("theirs.txt"), "utf8");
  execFileSync("age", ["-e", "-i", at("theirs.txt"), "-r", ours.recipient, "-o", at("theirs.age"), at("plain")]);
  const file = new Uint8Array(readFileSync(at("theirs.age")));
  assert.deepEqual(await dec(file, theirs), data);
  assert.deepEqual(await dec(file, ours.identity), data);
});
