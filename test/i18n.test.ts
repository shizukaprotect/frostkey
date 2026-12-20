import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { staticKeys, messageKeys, setLang, t, translateError } from "../src/i18n.ts";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");

test("every translatable element in index.html has a Turkish string", () => {
  const used = [...html.matchAll(/data-i18n(?:-html|-placeholder|-title|-aria-label)?="([^"]+)"/g)].map((m) => m[1]!);
  assert.ok(used.length > 50);
  const tr = new Set(staticKeys());
  assert.deepEqual(used.filter((k) => !tr.has(k)), []);
  assert.deepEqual(staticKeys().filter((k) => !used.includes(k)), [], "unused Turkish strings");
});

test("English and Turkish message tables have the same keys and placeholders", () => {
  assert.deepEqual(messageKeys("tr").sort(), messageKeys("en").sort());
  setLang("en"); const en = Object.fromEntries(messageKeys("en").map((k) => [k, t(k as never)]));
  setLang("tr");
  for (const k of messageKeys("en")) {
    const ph = (s: string): string[] => (s.match(/\{\w+\}/g) ?? []).sort();
    assert.deepEqual(ph(t(k as never)), ph(en[k]!), k);
  }
  assert.equal(t("pickedCount", { k: 2, n: 6 }), "Seçilen 2 / 6");
  setLang("en");
});

test("every error the core can throw has a Turkish translation", () => {
  const src = readdirSync(new URL("../src/", import.meta.url)).filter((f) => f.endsWith(".ts") && f !== "app.ts")
    .map((f) => readFileSync(new URL(`../src/${f}`, import.meta.url), "utf8")).join("\n");
  // RangeErrors are programmer errors (bad arguments), not something a user can trigger
  const samples = [...src.matchAll(/throw new Error\((["`])(.+?)\1/g)]
    .map((m) => m[2]!.replace(/\$\{what\}/g, "header").replace(/\$\{[^}]+\}/g, "7"))
    .filter((msg) => !msg.startsWith("unsupported hash") && !msg.startsWith("missing element")); // programmer errors
  assert.ok(samples.length >= 15, String(samples.length));
  setLang("tr");
  for (const msg of samples) assert.notEqual(translateError(msg), msg, `untranslated: ${msg}`);
  setLang("en");
  assert.equal(translateError("wrong password or tampered file"), "wrong password or tampered file");
});
