// Builds the browser extension in _extension/unpacked and as _extension/frostkey-paste-guard.zip.
// Content scripts cannot be modules, so the compiled modules are put into one file: each becomes a function that
// returns what it exports. The ZIP has fixed dates, so the same source always gives the same file.
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32 } from "node:zlib";

const root = join(dirname(fileURLToPath(import.meta.url)), ".."), out = join(root, "_extension"), build = join(out, "build"), unpacked = join(out, "unpacked");
await rm(unpacked, { recursive: true, force: true });
await mkdir(unpacked, { recursive: true });

async function bundle(entry) {
  const done = new Map(), parts = [];
  const add = async (path) => {
    if (done.has(path)) return done.get(path);
    const name = `m${done.size}`, names = [];
    done.set(path, name);
    let code = await readFile(join(build, path), "utf8");
    const imports = [...code.matchAll(/^import (?:(\w+)(?:, | ))?(?:\{([^}]*)\} )?from "(\.[^"]+)";$/gm)];
    const heads = [];
    for (const [all, whole, some, from] of imports) {
      const other = await add(posix.join(posix.dirname(path), from));
      const wanted = [...(whole ? [`default: ${whole}`] : []), ...(some ?? "").split(",").map((s) => s.trim().replace(/ as /, ": ")).filter(Boolean)];
      heads.push(`const { ${wanted.join(", ")} } = ${other};`);
      code = code.replace(all, "");
    }
    code = code.replace(/^export default /gm, () => { names.push("default: whole"); return "const whole = "; })
      .replace(/^export (async function\*?|function\*?|const|let|class) (\w+)/gm, (_, kind, id) => { names.push(id); return `${kind} ${id}`; });
    if (/^\s*(import|export)\b/m.test(code)) throw new Error(`${path}: an import or export that this script does not know`);
    parts.push(`const ${name} = (() => {\n${heads.join("\n")}\n${code}\nreturn { ${names.join(", ")} };\n})();`);
    return name;
  };
  await add(entry);
  return `// Built from ${entry.replace(/js$/, "ts")} by scripts/extension.mjs. Source: https://github.com/shizukaprotect/frostkey\n(() => {\n"use strict";\n${parts.join("\n")}\n})();\n`;
}
await writeFile(join(unpacked, "guard.js"), await bundle("extension/guard.js"));
await writeFile(join(unpacked, "popup.js"), await bundle("extension/popup.js"));
for (const f of ["manifest.json", "popup.html", "popup.css", "_locales"]) await cp(join(root, "extension", f), join(unpacked, f), { recursive: true });
await cp(join(root, "icons/icon-192.png"), join(unpacked, "icon.png"));
for (const f of ["LICENSE", "NOTICE"]) await cp(join(root, f), join(unpacked, f));

const FILES = ["manifest.json", "guard.js", "popup.html", "popup.css", "popup.js", "icon.png", "_locales/en/messages.json", "_locales/tr/messages.json", "LICENSE", "NOTICE"];
const bodies = [], list = [];
let at = 0;
for (const name of FILES) {
  const data = await readFile(join(unpacked, name)), path = Buffer.from(name), head = Buffer.alloc(30), entry = Buffer.alloc(46);
  // stored as it is: version | flags | method | time | date (1 January 2026) | checksum | sizes | length of the name
  const common = [[2, 20], [2, 0], [2, 0], [2, 0], [2, (46 << 9) | (1 << 5) | 1], [4, crc32(data)], [4, data.length], [4, data.length], [2, path.length], [2, 0]];
  const write = (b, start) => { let p = start; for (const [n, v] of common) { b.writeUIntLE(v, p, n); p += n; } };
  head.writeUInt32LE(0x04034b50, 0);
  write(head, 4);
  entry.writeUInt32LE(0x02014b50, 0);
  entry.writeUInt16LE(20, 4);
  write(entry, 6);
  entry.writeUInt32LE(at, 42);
  bodies.push(head, path, data);
  list.push(entry, path);
  at += 30 + path.length + data.length;
}
const index = Buffer.concat(list), end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0);
end.writeUInt16LE(FILES.length, 8);
end.writeUInt16LE(FILES.length, 10);
end.writeUInt32LE(index.length, 12);
end.writeUInt32LE(at, 16);
await writeFile(join(out, "frostkey-paste-guard.zip"), Buffer.concat([...bodies, index, end]));
console.log(`extension: ${FILES.length} files, ${Math.round((at + index.length) / 1024)} KB`);
