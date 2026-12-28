import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { audit, stem } from "../src/audit.ts";
import { openVault, type VaultEntry } from "../src/vault.ts";

const NOW = Date.UTC(2027, 0, 1);
const entry = (title: string, password: string, more: Partial<VaultEntry> = {}): VaultEntry =>
  ({ title, password, user: "", url: "", notes: "", path: [], fields: [], files: [], otp: null, expired: false, binned: false, since: NOW, linked: false, ...more });

test("finds what is wrong, and leaves the good ones alone", async () => {
  const strong = ["vQ7#mZt9", "LpR4wYb8", "N2x!"].join(""), other = ["hB5&kWs3", "TgJ6nCf1", "D9z?"].join("");
  const list = [entry("a", strong), entry("b", strong), entry("c", "123456789"), entry("d", other), entry("pin", "4711"), entry("e", ["Kardelen", "2024!"].join("")), entry("f", ["kardelen", "2025"].join("")),
    entry("ref", other, { linked: true }), entry("bin", strong, { binned: true }), entry("none", ""), entry("old", `${other}x`, { since: Date.UTC(2020, 0) }), entry("web", `${other}yz`, { url: "http://example.com/" }), entry("lan", `${strong}q`, { url: "http://192.168.1.1/" })];
  const r = await audit(list, [], NOW), of = (title: string): string[] => r.issues.get(list.find((e) => e.title === title)!) ?? [];
  assert.deepEqual(of("a"), ["reused"]);
  assert.deepEqual(of("b"), ["reused"]);
  assert.ok(of("c").includes("weak"));
  for (const title of ["d", "pin", "ref", "bin", "none", "lan"]) assert.deepEqual(of(title), [], title);
  assert.ok(of("e").includes("similar") && of("f").includes("similar"));
  assert.deepEqual([of("old"), of("web")], [["old"], ["plain"]]);
  assert.equal(r.checked, 11);
  assert.equal(r.good, r.checked - [...r.issues.values()].filter((i) => i.some((x) => x !== "old")).length);
});

test("stems", () => {
  assert.equal(stem("Kardelen2024!"), stem("!kardelen99"));
  assert.equal(stem("a1b2c3"), "");
  assert.equal(stem("123456"), "");
});

test("the age of a password comes from the history", async () => {
  const all = JSON.parse(readFileSync(new URL("./fixtures/vaults.json", import.meta.url), "utf8")) as Record<string, string>;
  for (const name of ["v4", "v3"]) {
    const { entries } = await openVault(new Uint8Array(Buffer.from(all[name]!, "base64")), ["çok", "gizli"].join(" "));
    // Banka & Co: changed in 2019 (other password), 2021 and 2023 with the password of today
    assert.equal(new Date(entries.find((e) => e.title === "Banka & Co")!.since!).getUTCFullYear(), 2021, name);
    assert.equal(entries.find((e) => e.title === "Kopya")!.linked, true);
  }
});
