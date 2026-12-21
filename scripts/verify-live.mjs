// Checks that the live site is exactly what this checkout builds.
//   git checkout "$(curl -s https://shizukaprotect.github.io/frostkey/BUILD)"
//   npm ci && npm run build && npm run site && npm run verify-live
// 1. downloads the live SHA256SUMS and compares it with _site/SHA256SUMS from the local build
// 2. downloads every listed file and checks its hash
// Optional argument: another base URL.
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";

const base = (process.argv[2] ?? "https://shizukaprotect.github.io/frostkey/").replace(/\/?$/, "/");
const local = await readFile(new URL("../_site/SHA256SUMS", import.meta.url), "utf8");
const get = async (path) => {
  const r = await fetch(new URL(path, base), { cache: "no-store" });
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
};
const live = new TextDecoder().decode(await get("SHA256SUMS"));
let ok = live === local;
if (!ok) console.error("The live SHA256SUMS differs from this build. Did you check out the commit in BUILD?");
for (const line of live.trim().split("\n")) {
  const [hash, path] = [line.slice(0, 64), line.slice(66)];
  const actual = createHash("sha256").update(await get(path)).digest("hex");
  if (actual !== hash) { ok = false; console.error(`MISMATCH ${path}`); }
}
console.log(ok ? `OK: every live file matches this build (${base})` : "FAILED");
process.exit(ok ? 0 : 1);
