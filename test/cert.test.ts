import { test } from "node:test";
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { fitsHost, readCertificates } from "../src/cert.ts";

const all = JSON.parse(readFileSync(new URL("./fixtures/certs.json", import.meta.url), "utf8")) as Record<string, string>;
const NOW = Date.UTC(2027, 0, 1);
const codes = async (text: string, now = NOW, host = ""): Promise<string[]> => (await readCertificates(text, now, host))[0]!.problems.map((p) => p.code).sort();

test("reads what Node reads", async () => {
  for (const text of Object.values(all)) {
    const pems = text.match(/-----BEGIN[\s\S]+?-----END CERTIFICATE-----/g)!, ours = await readCertificates(text, NOW);
    pems.forEach((pem, i) => {
      const theirs = new X509Certificate(pem), c = ours[i]!;
      assert.equal(c.sha256, theirs.fingerprint256.replaceAll(":", "").toLowerCase());
      assert.equal(c.serial, theirs.serialNumber.toLowerCase());
      assert.equal(c.from, Date.parse(theirs.validFrom));
      assert.equal(c.until, Date.parse(theirs.validTo));
      assert.equal(c.authority, theirs.ca);
      assert.equal(c.subject.find(([k]) => k === "CN")![1], /CN=(.*)/.exec(theirs.subject)![1]);
    });
    assert.deepEqual((await readCertificates(new Uint8Array(new X509Certificate(pems[0]!).raw), NOW))[0]!.sha256, ours[0]!.sha256, "DER and PEM are the same");
  }
});

test("chains and problems", async () => {
  const [leaf, root] = await readCertificates(all["chain"]!, NOW);
  assert.equal(leaf!.signedBy, 1);
  assert.deepEqual([leaf!.problems, root!.problems], [[], []]);
  assert.deepEqual(leaf!.names.map((n) => n.value), ["example.org", "*.example.org", "10.0.0.1", "2001:db8::1"]);
  assert.equal((await readCertificates(all["pss"]!, NOW))[0]!.signedBy, 1);
  assert.deepEqual(await codes(all["forged"]!), ["bad-signature"]);
  assert.deepEqual(await codes(all["bare"]!), ["long", "no-names", "self-signed", "weak-key"]);
  assert.deepEqual(await codes(all["chain"]!, Date.UTC(2028, 0)), ["expired"]);
  assert.deepEqual(await codes(all["chain"]!, Date.UTC(2026, 0)), ["early"]);
  assert.deepEqual(await codes(all["chain"]!, Date.UTC(2027, 10, 20)), ["soon"]);
  assert.deepEqual(await codes(all["chain"]!, NOW, "example.net"), ["wrong-host"]);
  assert.deepEqual(await codes(all["chain"]!, NOW, "www.example.org"), []);
});

test("host names", () => {
  const names = [{ kind: "dns", value: "*.Example.org" }, { kind: "ip", value: "2001:db8::1" }] as const;
  for (const [host, fits] of [["a.example.org", true], ["A.EXAMPLE.ORG.", true], ["example.org", false], ["a.b.example.org", false], ["[2001:db8::1]", true], ["evil-example.org", false]] as const) assert.equal(fitsHost([...names], host), fits, host);
});

test("damaged certificates give an error, whatever is broken", async () => {
  const der = new Uint8Array(new X509Certificate(all["chain"]!.split("-----END CERTIFICATE-----")[0]! + "-----END CERTIFICATE-----").raw);
  for (let n = 1; n < der.length; n += 5) await assert.rejects(readCertificates(der.slice(0, n), NOW), /malformed|no certificate/);
  for (let i = 0; i < der.length; i++) {
    const b = der.slice();
    b[i]! ^= 0x41;
    try { assert.notEqual((await readCertificates(b, NOW))[0]!.sha256, ""); } catch (e) { assert.match((e as Error).message, /malformed|no certificate/, String(i)); }
  }
  await assert.rejects(readCertificates(""), /paste a certificate/);
  await assert.rejects(readCertificates("hello"), /no certificate/);
});
