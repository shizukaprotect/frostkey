import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

test("the service worker precaches every module the app loads", () => {
  const sw = readFileSync(new URL("../sw.js", import.meta.url), "utf8");
  const shell = [...sw.matchAll(/^\s*"([^"]+)",$/gm)].map((m) => m[1]!);
  const walk = (dir: string): string[] => readdirSync(new URL(`../src/${dir}`, import.meta.url), { withFileTypes: true })
    .flatMap((e) => (e.isDirectory() ? walk(`${dir}${e.name}/`) : e.name.endsWith(".ts") ? [`dist/${dir}${e.name.replace(/\.ts$/, ".js")}`] : []));
  const modules = walk("");
  assert.ok(modules.includes("dist/app.js"));
  assert.deepEqual(modules.filter((m) => !shell.includes(m)), [], "add these to SHELL in sw.js and bump CACHE");
  for (const f of ["index.html", "src/style.css", "manifest.webmanifest"]) assert.ok(shell.includes(f), f);
  assert.match(sw, /dist\/vendor\/files\.json/, "vendored dependencies must be precached");
});

test("the version is the same in package.json, the footer and the service worker cache", async () => {
  const { readFileSync } = await import("node:fs");
  const read = (f: string) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
  const version = JSON.parse(read("package.json")).version as string;
  assert.match(read("index.html"), new RegExp(`<span id="version" translate="no">v${version.replace(/\./g, "\\.")}</span>`));
  assert.match(read("sw.js"), new RegExp(`const CACHE = "frostkey-v${version.replace(/\./g, "\\.")}"`));
});
