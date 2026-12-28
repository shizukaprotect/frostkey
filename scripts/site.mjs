// Assembles the static site in _site/ exactly as it is deployed, and writes
//   _site/BUILD       the git commit it was built from
//   _site/SHA256SUMS  the SHA-256 of every other file, sorted by path (sha256sum format)
// CI deploys this directory as it is, so anyone can rebuild a commit and compare checksums
// (see scripts/verify-live.mjs). Run `npm run build` first.
import { cp, mkdir, rm, readdir, readFile, writeFile, stat } from "node:fs/promises";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { join, relative, sep } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const site = join(root, "_site");
await rm(site, { recursive: true, force: true });
await mkdir(join(site, "src"), { recursive: true });
for (const p of ["index.html", "sw.js", "manifest.webmanifest", "NOTICE", "NOTICE", "icons", "fonts", "dist"]) await cp(join(root, p), join(site, p), { recursive: true });
await cp(join(root, "src/style.css"), join(site, "src/style.css"));
await mkdir(join(site, "extension"));
await cp(join(root, "_extension/frostkey-paste-guard.zip"), join(site, "extension/frostkey-paste-guard.zip"));

const commit = process.env["GITHUB_SHA"] ?? execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
await writeFile(join(site, "BUILD"), `${commit}\n`);

async function files(dir) {
  const out = [];
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...(await files(p)));
    else out.push(p);
  }
  return out;
}
const lines = [];
for (const f of await files(site)) {
  const rel = relative(site, f).split(sep).join("/");
  if (rel === "SHA256SUMS" || !(await stat(f)).isFile()) continue;
  lines.push(`${createHash("sha256").update(await readFile(f)).digest("hex")}  ${rel}`);
}
lines.sort((a, b) => (a.slice(66) < b.slice(66) ? -1 : 1));
await writeFile(join(site, "SHA256SUMS"), `${lines.join("\n")}\n`);
console.log(`_site: ${lines.length} files, commit ${commit.slice(0, 7)}`);
