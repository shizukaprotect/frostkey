// Copies the parts of runtime dependencies the browser needs into dist/vendor/ and points the
// compiled modules at them, so the site works without a bundler, a CDN or a network.
//   - follows the relative imports of each entry file and copies only that closure
//   - copies the package's LICENSE next to it
//   - rewrites `from "@noble/hashes/..."` in dist/*.js to the vendored relative path
//   - writes dist/vendor/files.json, which the service worker precaches
import { readFile, writeFile, mkdir, copyFile, readdir } from "node:fs/promises";
import { dirname, join, relative, posix } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "dist");
const PACKAGES = [
  { name: "@noble/hashes", entries: ["argon2.js", "blake2.js", "scrypt.js", "hkdf.js", "hmac.js", "sha2.js", "sha3.js"], dir: "noble-hashes" },
  { name: "@noble/ciphers", entries: ["chacha.js"], dir: "noble-ciphers" },
];

const copied = [];
for (const pkg of PACKAGES) {
  const src = join(root, "node_modules", pkg.name);
  const out = join(dist, "vendor", pkg.dir);
  await mkdir(out, { recursive: true });
  const queue = [...pkg.entries];
  const seen = new Set();
  while (queue.length) {
    const file = queue.shift();
    if (seen.has(file)) continue;
    seen.add(file);
    const code = await readFile(join(src, file), "utf8");
    for (const m of code.matchAll(/(?:import|export)\s[^'"]*?from\s*['"](\.\/[^'"]+)['"]/g)) queue.push(posix.normalize(m[1]));
    for (const m of code.matchAll(/import\s*['"](\.\/[^'"]+)['"]/g)) queue.push(posix.normalize(m[1]));
    await writeFile(join(out, file), code);
    copied.push(posix.join("dist/vendor", pkg.dir, file));
  }
  for (const lic of ["LICENSE", "LICENSE.md"]) {
    try { await copyFile(join(src, lic), join(out, "LICENSE")); break; } catch { /* try next name */ }
  }
}

// rewrite bare specifiers in the compiled app (dist root and subfolders, not vendor/)
async function walk(dir) {
  const out = [];
  for (const e of await readdir(dir, { withFileTypes: true })) {
    if (e.name === "vendor") continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...(await walk(p)));
    else if (e.name.endsWith(".js")) out.push(p);
  }
  return out;
}
for (const file of await walk(dist)) {
  let code = await readFile(file, "utf8");
  let changed = false;
  for (const pkg of PACKAGES) {
    const rel = posix.join(relative(dirname(file), join(dist, "vendor", pkg.dir)).split("\\").join("/"));
    const re = new RegExp(`(from\\s*["'])${pkg.name.replace("/", "\\/")}\\/`, "g");
    code = code.replace(re, (_, p1) => { changed = true; return `${p1}${rel.startsWith(".") ? rel : `./${rel}`}/`; });
  }
  if (changed) await writeFile(file, code);
}
await writeFile(join(dist, "vendor", "files.json"), JSON.stringify(copied, null, 2) + "\n");
console.log(`vendored ${copied.length} files`);
