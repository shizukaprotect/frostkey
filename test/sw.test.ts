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
