// End-to-end tests: the built app in a real browser, served from a local static server.
// Run with `npm run test:e2e` (builds first). BROWSER=chromium (default), firefox or webkit picks
// the engine; CHROME_PATH uses an installed Chrome instead of Playwright's Chromium.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { readFile, writeFile, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join, normalize } from "node:path";
import { chromium, firefox, webkit, type Browser, type BrowserContext, type Page } from "playwright";
import { createRequire } from "node:module";

const ENGINE = (process.env["BROWSER"] ?? "chromium") as "chromium" | "firefox" | "webkit";

const ROOT = new URL("../../", import.meta.url).pathname;
const TYPES: Record<string, string> = {
  ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png",
  ".webmanifest": "application/manifest+json", ".txt": "text/plain",
};

let server: Server;
let base = "";
let browser: Browser;
let tmp = "";

before(async () => {
  server = createServer(async (req, res) => {
    if (req.url === "/__time") {
      res.writeHead(200, { "content-type": "text/plain", "cache-control": "no-store" });
      res.end(String(process.hrtime.bigint()));
      return;
    }
    if (req.url === "/__framed.html") {
      // an "attacker" page that frames FrostKey without letting it navigate the top window
      res.writeHead(200, { "content-type": "text/html" });
      res.end(`<!doctype html><title>evil</title><iframe id="f" src="${base}" sandbox="allow-scripts allow-same-origin" width="800" height="600"></iframe>`);
      return;
    }
    const path = normalize(decodeURIComponent(new URL(req.url ?? "/", "http://x").pathname)).replace(/^(\.\.[/\\])+/, "");
    const file = join(ROOT, path.endsWith("/") ? `${path}index.html` : path);
    try {
      const body = await readFile(file);
      res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream" });
      res.end(body);
    } catch {
      res.writeHead(404).end("not found");
    }
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const addr = server.address();
  base = `http://localhost:${typeof addr === "object" && addr ? addr.port : 0}/`;
  browser = ENGINE === "chromium"
    ? await chromium.launch(process.env["CHROME_PATH"] ? { executablePath: process.env["CHROME_PATH"], args: ["--no-sandbox"] } : {})
    : await { firefox, webkit }[ENGINE].launch();
  tmp = await mkdtemp(join(tmpdir(), "frostkey-e2e-"));
});

after(async () => {
  await browser?.close();
  await new Promise((ok) => server?.close(ok));
});

/** New context + page; fails the test on any page error or console error, and on any request leaving localhost. */
async function open(
  path = "", opts: Parameters<Browser["newContext"]>[0] = {}, prepare?: (ctx: BrowserContext) => Promise<void>,
): Promise<{ ctx: BrowserContext; page: Page; errors: string[]; external: string[] }> {
  const ctx = await browser.newContext({ acceptDownloads: true, locale: "en-US", ...opts });
  await prepare?.(ctx);
  const errors: string[] = [];
  const external: string[] = [];
  ctx.on("request", (r) => { if (!r.url().startsWith(base) && !r.url().startsWith("blob:") && !r.url().startsWith("data:")) external.push(r.url()); });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.goto(base + path);
  if (!path.startsWith("__")) await page.waitForSelector("html[data-ready]");
  return { ctx, page, errors, external };
}

test("loads without errors and makes no outside requests", async () => {
  const { ctx, page, errors, external } = await open();
  await page.fill("#pw", "password");
  assert.equal(await page.textContent("#pw-label"), "very weak");
  assert.match((await page.textContent("#gen-out")) ?? "", /^.{20}$/);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});

test("personal facts make the meter flag a password built from them", async () => {
  const { ctx, page, errors } = await open();
  await page.fill("#pw", "Shizuka2003!");
  await page.waitForFunction(() => document.getElementById("pw-label")?.textContent === "weak");
  await page.fill("#pw-personal", "Shizuka, 2003, İstanbul");
  await page.waitForFunction(() => document.getElementById("pw-label")?.textContent === "very weak");
  assert.match((await page.textContent("#pw-notes"))!, /personal information/);
  await page.fill("#pw-personal", "");
  await page.waitForFunction(() => document.getElementById("pw-label")?.textContent !== "very weak");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("breach check sends only a 5-character prefix, and only on click", async () => {
  // WebKit does not let the test intercept requests from a page a service worker controls,
  // so the worker is blocked here: the mock must answer, never the real API
  const { ctx, page, errors } = await open("", { serviceWorkers: "block" });
  const hits: string[] = [];
  await ctx.route("https://api.pwnedpasswords.com/**", async (route) => {
    // the Add-Padding header makes the browser send a CORS preflight first; some engines let the
    // test see it, so answer it the way the real API does
    if (route.request().method() === "OPTIONS") {
      await route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "Add-Padding", "access-control-allow-methods": "GET" } });
      return;
    }
    hits.push(route.request().url());
    await route.fulfill({ status: 200, body: "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\nAAAA:0", headers: { "access-control-allow-origin": "*" } });
  });
  await page.fill("#pw", "password");
  await page.waitForTimeout(300);
  assert.deepEqual(hits, []);
  const seen: string[] = [];
  page.on("request", (r) => { if (r.url().includes("pwnedpasswords")) seen.push(`${r.method()} ${r.url()}`); });
  page.on("requestfailed", (r) => { if (r.url().includes("pwnedpasswords")) seen.push(`FAILED ${r.method()} ${r.failure()?.errorText}`); });
  await page.click("#pwned-btn");
  try {
    await page.waitForFunction(() => document.getElementById("pwned-out")?.textContent?.includes("42"), null, { timeout: 15_000 });
  } catch {
    throw new Error(`no result; status "${await page.textContent("#pwned-out")}"; mock saw ${JSON.stringify(hits)}; requests ${JSON.stringify(seen)}; errors ${JSON.stringify(errors)}`);
  }
  assert.deepEqual(hits, ["https://api.pwnedpasswords.com/range/5BAA6"]);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("text encryption round trip and wrong password", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  await page.fill("#enc-in", "Gizli mesaj ❄");
  await page.fill("#enc-pw", "demo123");
  await page.click("#enc-btn");
  await page.waitForFunction(() => (document.getElementById("enc-out") as HTMLTextAreaElement).value.startsWith("FK2."), null, { timeout: 20_000 });
  await page.fill("#enc-in", await page.inputValue("#enc-out"));
  await page.fill("#enc-pw", "wrong");
  await page.click("#dec-btn");
  await page.waitForFunction(() => document.getElementById("enc-status")?.textContent?.includes("wrong password"), null, { timeout: 20_000 });
  await page.fill("#enc-pw", "demo123");
  await page.click("#dec-btn");
  await page.waitForFunction(() => (document.getElementById("enc-out") as HTMLTextAreaElement).value === "Gizli mesaj ❄", null, { timeout: 20_000 });
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("file encryption round trip restores name and bytes", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  const original = join(tmp, "rapor.txt");
  const content = "dosya içeriği ❄\n".repeat(500);
  await writeFile(original, content);
  await page.setInputFiles("#file-in", original);
  await page.fill("#file-pw", "demo123");
  const [enc] = await Promise.all([page.waitForEvent("download", { timeout: 30_000 }), page.click("#file-btn")]);
  assert.equal(enc.suggestedFilename(), "rapor.txt.fkey");
  const encPath = join(tmp, "rapor.txt.fkey");
  await enc.saveAs(encPath);
  await page.setInputFiles("#file-in", encPath);
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Decrypt & download");
  const [dec] = await Promise.all([page.waitForEvent("download", { timeout: 30_000 }), page.click("#file-btn")]);
  assert.equal(dec.suggestedFilename(), "rapor.txt");
  const outPath = join(tmp, "out.txt");
  await dec.saveAs(outPath);
  assert.equal(await readFile(outPath, "utf8"), content);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("large file is processed in chunks with progress", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  const big = join(tmp, "video.bin");
  const data = Buffer.alloc(3 * 1024 * 1024 + 4321);
  for (let i = 0; i < data.length; i += 4096) data.writeUInt32LE(i, i);
  await writeFile(big, data);
  await page.setInputFiles("#file-in", big);
  await page.fill("#file-pw", "demo123");
  const [enc] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), page.click("#file-btn")]);
  const encPath = join(tmp, "video.bin.fkey");
  await enc.saveAs(encPath);
  const encBytes = await readFile(encPath);
  assert.equal(encBytes.subarray(0, 4).toString(), "FKF2");
  assert.equal(encBytes.length, data.length + 48 + 272 + 4 * 16); // header + metadata + 4 chunk tags
  await page.setInputFiles("#file-in", encPath);
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Decrypt & download");
  const [dec] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), page.click("#file-btn")]);
  const outPath = join(tmp, "video-out.bin");
  await dec.saveAs(outPath);
  assert.ok((await readFile(outPath)).equals(data));
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("files over 64 MB stream to disk; a wrong password saves nothing", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  // stand-in for the File System Access API save dialog
  await page.evaluate(() => {
    const w = window as unknown as Record<string, unknown>;
    w["showSaveFilePicker"] = async ({ suggestedName }: { suggestedName: string }) => {
      const rec = { name: suggestedName, parts: [] as Uint8Array[], closed: false, aborted: false };
      w["__saved"] = rec;
      return { createWritable: async () => ({
        write: async (d: Uint8Array) => { rec.parts.push(d.slice()); },
        close: async () => { rec.closed = true; },
        abort: async () => { rec.aborted = true; },
      }) };
    };
  });
  const big = join(tmp, "disk.bin");
  const data = Buffer.alloc(65 * 1024 * 1024 + 99);
  for (let i = 0; i < data.length; i += 65536) data.writeUInt32LE(i, i);
  await writeFile(big, data);
  await page.setInputFiles("#file-in", big);
  await page.fill("#file-pw", "demo123");
  let downloads = 0;
  page.on("download", () => downloads++);
  await page.click("#file-btn");
  await page.waitForFunction(() => /Encrypted:/.test(document.getElementById("file-status")?.textContent ?? ""), null, { timeout: 120_000 });
  const enc = await page.evaluate(() => {
    const rec = (window as unknown as { __saved: { name: string; parts: Uint8Array[]; closed: boolean } }).__saved;
    const size = rec.parts.reduce((n, p) => n + p.length, 0);
    // feed the result back in as the next file
    const dt = new DataTransfer();
    dt.items.add(new File(rec.parts as BlobPart[], rec.name));
    const input = document.getElementById("file-in") as HTMLInputElement;
    input.files = dt.files;
    input.dispatchEvent(new Event("change"));
    return { name: rec.name, size, closed: rec.closed };
  });
  assert.deepEqual(enc, { name: "disk.bin.fkey", size: data.length + 48 + 272 + 66 * 16, closed: true });
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Decrypt & download");

  await page.fill("#file-pw", "wrong");
  await page.click("#file-btn");
  await page.waitForFunction(() => /wrong password/.test(document.getElementById("file-status")?.textContent ?? ""), null, { timeout: 60_000 });
  const bad = await page.evaluate(() => (window as unknown as { __saved: { closed: boolean; aborted: boolean } }).__saved);
  assert.equal(bad.closed, false);
  assert.equal(bad.aborted, true);

  await page.fill("#file-pw", "demo123");
  await page.click("#file-btn");
  await page.waitForFunction(() => /Decrypted and verified/.test(document.getElementById("file-status")?.textContent ?? ""), null, { timeout: 120_000 });
  const digest = await page.evaluate(async () => {
    const rec = (window as unknown as { __saved: { name: string; parts: Uint8Array[]; closed: boolean } }).__saved;
    const buf = await new Blob(rec.parts as BlobPart[]).arrayBuffer();
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    return { name: rec.name, closed: rec.closed, hex: [...h].map((b) => b.toString(16).padStart(2, "0")).join("") };
  });
  const { createHash } = await import("node:crypto");
  assert.deepEqual(digest, { name: "disk.bin", closed: true, hex: createHash("sha256").update(data).digest("hex") });
  assert.equal(downloads, 0, "nothing should go through the download bar");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("without the File System Access API, large files round-trip (streamed by the service worker outside WebKit)", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.addInitScript(() => Object.defineProperty(window, "showSaveFilePicker", { value: undefined }));
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  assert.ok(await page.evaluate(() => navigator.serviceWorker.controller !== null && !("showSaveFilePicker" in window && (window as unknown as Record<string, unknown>)["showSaveFilePicker"])));
  const big = join(tmp, "stream.bin");
  const data = Buffer.alloc(70 * 1024 * 1024 + 5);
  for (let i = 0; i < data.length; i += 65536) data.writeUInt32LE(i ^ 0x5a5a, i);
  await writeFile(big, data);
  await page.setInputFiles("#file-in", big);
  await page.fill("#file-pw", "demo123");
  const [enc] = await Promise.all([page.waitForEvent("download", { timeout: 120_000 }), page.click("#file-btn")]);
  assert.equal(enc.suggestedFilename(), "stream.bin.fkey");
  const encPath = join(tmp, "stream.bin.fkey");
  await enc.saveAs(encPath);
  assert.equal(await enc.failure(), null);
  assert.equal((await readFile(encPath)).length, data.length + 48 + 272 + 71 * 16);

  await page.setInputFiles("#file-in", encPath);
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Decrypt & download");
  const [dec] = await Promise.all([page.waitForEvent("download", { timeout: 120_000 }), page.click("#file-btn")]);
  const outPath = join(tmp, "stream-out.bin");
  await dec.saveAs(outPath);
  assert.ok((await readFile(outPath)).equals(data));

  // a wrong password fails before anything is downloaded; a tampered file aborts the download
  const bad = await readFile(encPath);
  bad[bad.length - 1000] ^= 1;
  const badPath = join(tmp, "stream-bad.bin.fkey");
  await writeFile(badPath, bad);
  await page.setInputFiles("#file-in", badPath);
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Decrypt & download");
  if (ENGINE === "webkit") {
    // in-memory fallback: nothing is offered for download when a chunk fails
    let downloads = 0;
    page.on("download", () => downloads++);
    await page.click("#file-btn");
    await page.waitForFunction(() => /tampered/.test(document.getElementById("file-status")?.textContent ?? ""), null, { timeout: 120_000 });
    assert.equal(downloads, 0);
  } else {
    const [broken] = await Promise.all([page.waitForEvent("download", { timeout: 120_000 }), page.click("#file-btn")]);
    assert.notEqual(await broken.failure(), null, "the partial download must fail");
    await page.waitForFunction(() => /tampered/.test(document.getElementById("file-status")?.textContent ?? ""));
  }
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("age files: encrypt in the app, decrypt with the age CLI and back", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  const src = join(tmp, "notes.txt");
  await writeFile(src, "age interop from the browser\n".repeat(5000));
  await page.setInputFiles("#file-in", src);
  await page.selectOption("#file-format", "age");
  await page.fill("#file-pw", "kar-elma-gemi");
  const [enc] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), page.click("#file-btn")]);
  assert.equal(enc.suggestedFilename(), "notes.txt.age");
  const agePath = join(tmp, "notes.txt.age");
  await enc.saveAs(agePath);
  assert.match((await readFile(agePath)).subarray(0, 60).toString(), /^age-encryption\.org\/v1\n-> scrypt \S{22} 18\n/);
  const { spawnSync } = await import("node:child_process");
  const helper = new URL("../helpers/age-cli.py", import.meta.url).pathname;
  if (spawnSync("age", ["--version"]).status === 0) {
    const r = spawnSync("python3", [helper, "decrypt", "kar-elma-gemi", agePath, join(tmp, "notes.cli.txt")]);
    assert.equal(r.status, 0, String(r.stderr));
    assert.ok((await readFile(join(tmp, "notes.cli.txt"))).equals(await readFile(src)));
  }
  // and the app opens it again, detecting the format by itself
  await page.setInputFiles("#file-in", agePath);
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Decrypt & download");
  assert.ok(await page.isDisabled("#file-format"));
  const [dec] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), page.click("#file-btn")]);
  assert.equal(dec.suggestedFilename(), "notes.txt");
  await dec.saveAs(join(tmp, "notes.out.txt"));
  assert.ok((await readFile(join(tmp, "notes.out.txt"))).equals(await readFile(src)));
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("JWT: verifies an HS256 signature and rejects a tampered token", async () => {
  const { ctx, page, errors } = await open("#jwt");
  const { createHmac } = await import("node:crypto");
  const b64u = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const head = `${b64u({ alg: "HS256", typ: "JWT" })}.${b64u({ sub: "1", exp: 4102444800 })}`;
  const token = `${head}.${createHmac("sha256", "s3cret").update(head).digest("base64url")}`;
  await page.fill("#jwt-in", token);
  await page.fill("#jwt-key", "s3cret");
  await page.click("#jwt-verify");
  await page.waitForFunction(() => /valid/.test(document.getElementById("jwt-status")?.textContent ?? ""));
  assert.match((await page.textContent("#jwt-status"))!, /^Signature is valid \(HS256\)/);
  await page.fill("#jwt-in", token.replace(/\.[^.]+\./, `.${b64u({ sub: "2", exp: 4102444800 })}.`));
  assert.equal(await page.textContent("#jwt-status"), "", "an edit clears the old verdict");
  await page.click("#jwt-verify");
  await page.waitForFunction(() => /NOT valid/.test(document.getElementById("jwt-status")?.textContent ?? ""));
  assert.deepEqual(errors, []);
  await ctx.close();
});

const P256_JWK = { kty: "EC", crv: "P-256", x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" };
/** One sound key, one off its curve with a long kid, one with only a note and one that cannot be read. */
const MIXED_JWKS = JSON.stringify({ keys: [
  { ...P256_JWK, kid: "good" }, { ...P256_JWK, x: P256_JWK.y, kid: "k".repeat(120) }, { ...P256_JWK, alg: "XY1", kid: "note" }, { kty: "AKP", kid: "other" },
] });
async function checkKeys(page: Page, text: string): Promise<string> {
  await page.fill("#key-in", text);
  await page.click("#key-btn");
  await page.waitForFunction(() => document.getElementById("key-status")?.textContent);
  return (await page.textContent("#key-status"))!;
}
async function selfTest(page: Page): Promise<string[]> {
  await page.click("#st-btn");
  await page.waitForFunction(() => document.querySelector("#st-out li") && !(document.getElementById("st-btn") as HTMLButtonElement).disabled, null, { timeout: 120_000 });
  return page.locator("#st-out li").allInnerTexts();
}

test("key check: type, fingerprint and problems; private keys are refused", async () => {
  const { ctx, page, errors, external } = await open("#key");
  const { generateKeyPairSync, createHash } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 1024 });
  assert.match(await checkKeys(page, publicKey.export({ type: "spki", format: "pem" }).toString()), /Problems found/);
  const card = (await page.textContent("#key-out"))!;
  assert.match(card, /RSA.*1,024 bits/);
  assert.match(card, /only 1024 bits/);
  assert.ok(card.includes(createHash("sha256").update(publicKey.export({ type: "spki", format: "der" })).digest("hex")));

  await page.fill("#key-in", "");
  assert.equal(await page.textContent("#key-status"), "", "an edit clears the old verdict");
  assert.equal(await page.locator("#key-out .key").count(), 0);
  assert.equal(await checkKeys(page, JSON.stringify(P256_JWK)), "No known problem found.");
  assert.match(await checkKeys(page, privateKey.export({ type: "pkcs8", format: "pem" }).toString()), /never paste a private key/);
  assert.equal(await page.locator("#key-out .key").count(), 0);

  assert.match(await checkKeys(page, MIXED_JWKS), /^3 checked, 1 with problems\. Do not use those\. 1 could not be checked\.$/);
  assert.equal(await page.locator("#key-out .key").count(), 4);
  await page.click(".lang button[data-lang='tr']"); // the verdict is translated in place
  assert.match((await page.textContent("#key-status"))!, /3 anahtar denetlendi, 1 tanesi sorunlu/);
  assert.match((await page.textContent("#key-out"))!, /eğrisinin üzerinde değil/);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});

test("self-test: nothing fails in this browser, and the page stays responsive", async () => {
  const { ctx, page, errors, external } = await open("#selftest");
  await page.evaluate(() => {
    const w = window as unknown as { __ticks: number };
    w.__ticks = 0;
    setInterval(() => { w.__ticks++; }, 20);
  });
  const rows = await selfTest(page);
  // a browser may lack an algorithm (Ed25519 is recent), but whatever it has must be right
  assert.deepEqual(rows.filter((r) => !/^(pass|not supported)/.test(r)), []);
  assert.ok(rows.length >= 30, String(rows.length));
  assert.ok(rows.filter((r) => r.startsWith("not supported")).length <= 1, rows.join(" / "));
  assert.match((await page.textContent("#st-status"))!, /checks passed/);
  assert.ok(await page.evaluate(() => (window as unknown as { __ticks: number }).__ticks) > 5, "timers ran during the test");
  await page.click(".lang button[data-lang='tr']");
  assert.match((await page.textContent("#st-status"))!, /sınama/);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});

test("passphrase: built-in list, picking words, and a .txt word file", async () => {
  const { ctx, page, errors } = await open("#passphrase");
  assert.ok(await page.isVisible("#pp-start"));
  assert.ok(await page.isHidden("#pp-main"));
  await page.click("#pp-no");
  await page.waitForSelector("#pp-chips button");
  assert.equal((await page.textContent("#pp-out"))?.split("-").length, 6);
  await page.selectOption("#pp-lang", "tr");
  await page.fill("#pp-search", "yıldız");
  await page.click("#pp-chips button:text-is('yıldız')");
  assert.ok((await page.textContent("#pp-out"))?.split("-").includes("yıldız"));
  assert.equal(await page.textContent("#pp-picked-count"), "Picked 1 / 7");

  await page.click("#pp-change");
  await page.click("#pp-yes");
  const three = join(tmp, "three.txt");
  await writeFile(three, "Shizuka\nProtect\nFrostkey\n");
  await page.setInputFiles("#pp-file", three);
  await page.waitForFunction(() => document.getElementById("pp-custom-status")?.textContent?.includes("Found 3"));
  assert.ok(await page.isDisabled("#pp-file-next"));
  const many = join(tmp, "many.txt");
  await writeFile(many, ["Shizuka", "Protect", "Frostkey", ...Array.from({ length: 70 }, (_, i) => `kelime${String.fromCharCode(97 + (i % 26))}${String.fromCharCode(97 + Math.floor(i / 26))}`)].join("\n"));
  await page.setInputFiles("#pp-file", many);
  await page.waitForFunction(() => !(document.getElementById("pp-file-next") as HTMLButtonElement).disabled);
  await page.click("#pp-file-next");
  await page.click("#pp-chips button:text-is('frostkey')");
  assert.ok((await page.textContent("#pp-out"))?.split("-").includes("frostkey"));
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("Turkish interface: switch, translated output, remembered after reload", async () => {
  const { ctx, page, errors } = await open();
  await page.click(".lang button[data-lang='tr']");
  assert.equal(await page.getAttribute("html", "lang"), "tr");
  assert.equal(await page.textContent("[data-tab='strength']"), "Güç");
  await page.fill("#pw", "password");
  assert.equal(await page.textContent("#pw-label"), "çok zayıf");
  assert.match((await page.textContent("#pw-notes")) ?? "", /en sık kullanılan/);
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  assert.equal(await page.textContent("[data-tab='passphrase']"), "Parola cümlesi");
  await page.click(".lang button[data-lang='en']");
  assert.equal(await page.textContent("[data-tab='passphrase']"), "Passphrase");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("Trusted Types: plain strings are refused at HTML sinks, translations still render", async () => {
  const { ctx, page, errors } = await open();
  const tt = await page.evaluate(() => "trustedTypes" in globalThis);
  if (tt) {
    // the CSP requires Trusted Types, so a raw string at innerHTML must throw
    const blocked = await page.evaluate(() => { try { document.createElement("div").innerHTML = "<b>x</b>"; return false; } catch { return true; } });
    assert.equal(blocked, true);
  }
  await page.click(".lang button[data-lang='tr']");
  assert.match((await page.innerHTML("[data-i18n-html='genHint']")) ?? "", /<code>crypto\.getRandomValues<\/code>/);
  await page.click(".lang button[data-lang='en']");
  // the one deliberate violation above is reported on the console; anything else is a real error
  assert.deepEqual(errors.filter((e) => !/TrustedHTML|require-trusted-types-for/.test(e)), []);
  await ctx.close();
});

test("Turkish is chosen automatically for Turkish browsers", async () => {
  const { ctx, page } = await open("", { locale: "tr-TR" });
  assert.equal(await page.textContent("h2"), "Şifre gücü");
  await ctx.close();
});

test("fits a phone screen without sideways scrolling", async () => {
  const { ctx, page } = await open("#passphrase", { viewport: { width: 360, height: 780 } });
  await page.click("#pp-no");
  await page.waitForSelector("#pp-chips button");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.ok(overflow <= 0, `page is ${overflow}px too wide`);
  await ctx.close();
});

test("key check and self-test results fit a phone screen in both languages", async () => {
  for (const locale of ["en-US", "tr-TR"]) {
    const { ctx, page, errors } = await open("#key", { viewport: { width: 390, height: 780 }, locale });
    const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    await checkKeys(page, MIXED_JWKS);
    assert.ok((await overflow()) <= 0, `${locale}: key check is ${await overflow()}px too wide`);
    await page.click("#tab-selftest");
    await selfTest(page);
    assert.ok((await overflow()) <= 0, `${locale}: self-test is ${await overflow()}px too wide`);
    assert.deepEqual(errors, []);
    await ctx.close();
  }
});

test("keyboard: tabs follow the WAI-ARIA pattern", async () => {
  const { ctx, page, errors } = await open();
  await page.focus("#tab-strength");
  await page.keyboard.press("ArrowRight");
  assert.equal(await page.evaluate(() => document.activeElement?.id), "tab-generate");
  assert.ok(await page.isVisible("#generate"));
  assert.equal(await page.getAttribute("#tab-strength", "tabindex"), "-1");
  await page.keyboard.press("End");
  assert.equal(await page.evaluate(() => document.activeElement?.id), "tab-selftest");
  await page.keyboard.press("ArrowRight"); // wraps around
  assert.equal(await page.evaluate(() => document.activeElement?.id), "tab-strength");
  await page.keyboard.press("ArrowLeft");
  assert.equal(await page.getAttribute("#tab-selftest", "aria-selected"), "true");
  await page.keyboard.press("Tab"); // leaves the tab list into the panel
  assert.equal(await page.evaluate(() => document.activeElement?.id), "selftest");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("accessibility: every field has a name and text meets WCAG AA contrast", async () => {
  for (const lang of ["en", "tr"] as const) {
    const { ctx, page, errors } = await open("", { locale: lang === "tr" ? "tr-TR" : "en-US" });
    for (const tab of ["strength", "generate", "passphrase", "hash", "encrypt", "jwt", "key", "selftest"]) {
      await page.click(`#tab-${tab}`);
      if (tab === "passphrase") await page.click("#pp-no").catch(() => {});
      if (tab === "key") await checkKeys(page, MIXED_JWKS);
      if (tab === "selftest") await selfTest(page);
      const problems = await page.evaluate(() => {
        const out: string[] = [];
        const rgb = (c: string): number[] => (c.match(/[\d.]+/g) ?? []).map(Number);
        const lum = ([r, g, b]: number[]): number => {
          const f = (v: number): number => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
          return 0.2126 * f(r!) + 0.7152 * f(g!) + 0.0722 * f(b!);
        };
        const bgOf = (el: Element | null): number[] => {
          for (; el; el = el.parentElement) {
            const c = rgb(getComputedStyle(el).backgroundColor);
            if (c.length === 3 || (c.length === 4 && c[3]! > 0.5)) return c.slice(0, 3);
          }
          return [12, 14, 19];
        };
        const visible = (el: Element): boolean => (el as HTMLElement).offsetParent !== null || getComputedStyle(el).position === "fixed";
        for (const el of document.querySelectorAll("input:not([type=hidden]), textarea, select")) {
          if (!visible(el) && (el as HTMLInputElement).type !== "file") continue;
          const named = el.getAttribute("aria-label") || (el as HTMLInputElement).labels?.length || el.getAttribute("aria-labelledby");
          if (!named) out.push(`no name: #${el.id}`);
        }
        for (const el of document.querySelectorAll("body *")) {
          if (!visible(el) || (el as HTMLButtonElement).disabled) continue;
          const text = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent!.trim());
          if (!text) continue;
          const st = getComputedStyle(el);
          if (st.visibility === "hidden" || Number(st.opacity) < 1) continue;
          const fg = lum(rgb(st.color)), bg = lum(bgOf(el));
          const ratio = (Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05);
          const large = parseFloat(st.fontSize) >= 24 || (parseFloat(st.fontSize) >= 18.66 && Number(st.fontWeight) >= 700);
          if (ratio < (large ? 3 : 4.5)) out.push(`${ratio.toFixed(2)}:1 ${el.tagName.toLowerCase()}#${el.id}.${el.className} "${el.textContent!.trim().slice(0, 30)}"`);
        }
        return out;
      });
      assert.deepEqual(problems, [], `${lang}/${tab}`);
    }
    assert.deepEqual(errors, []);
    await ctx.close();
  }
});

test("passwords and keys are cleared after 5 minutes in the background", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  await page.clock.install();
  await page.fill("#enc-pw", "secret one");
  await page.fill("#file-pw", "secret two");
  await page.click("#tab-jwt");
  await page.fill("#jwt-key", "hmac secret");
  await page.click("#tab-key");
  await page.fill("#key-in", "pasted by mistake");
  const hide = (state: "hidden" | "visible") => page.evaluate((st) => {
    Object.defineProperty(document, "visibilityState", { value: st, configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  }, state);
  await hide("hidden");
  await page.clock.runFor(4 * 60_000);
  await hide("visible"); // coming back in time keeps everything
  assert.equal(await page.inputValue("#enc-pw"), "secret one");
  await hide("hidden");
  await page.clock.runFor(5 * 60_000 + 1000);
  for (const id of ["#enc-pw", "#file-pw", "#jwt-key", "#key-in"]) assert.equal(await page.inputValue(id), "", id);
  assert.match((await page.textContent("#enc-status"))!, /cleared after 5 minutes/);
  assert.deepEqual(errors, []);
  await ctx.close();
});

// axe-core (devDependency) checks WCAG 2.2 A/AA rules on every tab, in both languages.
let axePath: string | undefined;
try { axePath = createRequire(import.meta.url).resolve("axe-core/axe.min.js"); } catch { /* not installed */ }
test("axe-core finds no WCAG A/AA violations", { skip: !axePath && "axe-core is not installed" }, async () => {
  for (const locale of ["en-US", "tr-TR"]) {
    // bypassCSP only lets the test inject axe. WebKit still applies the page's Trusted Types rule to
    // axe's own DOM writes, so this test (about accessibility, not the CSP) gets the page without
    // it; the Trusted Types test above checks the real policy in every engine.
    const { ctx, page, errors } = await open("", { locale, bypassCSP: true, serviceWorkers: "block" }, (c) => c.route(base, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, body: (await res.text()).replace("; require-trusted-types-for 'script'; trusted-types frostkey", "") });
    }));
    await page.addScriptTag({ path: axePath! });
    for (const tab of ["strength", "generate", "passphrase", "hash", "encrypt", "jwt", "key", "selftest"]) {
      await page.click(`#tab-${tab}`);
      if (tab === "passphrase") await page.click("#pp-no").catch(() => {});
      if (tab === "key") await checkKeys(page, MIXED_JWKS);
      if (tab === "selftest") await selfTest(page);
      const violations = await page.evaluate(async () => {
        const axe = (window as unknown as { axe: { run(ctx: Document, o: object): Promise<{ violations: { id: string; impact: string; nodes: { target: string[] }[] }[] }> } }).axe;
        const r = await axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } });
        return r.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).slice(0, 5).join(", ")}`);
      });
      assert.deepEqual(violations, [], `${locale} / ${tab}`);
    }
    assert.deepEqual(errors, []);
    await ctx.close();
  }
});

test("refuses to run inside a frame (clickjacking)", async () => {
  // the "attacker" is another origin (127.0.0.1) framing FrostKey (localhost)
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto(base.replace("localhost", "127.0.0.1") + "__framed.html");
  const frame = page.frameLocator("#f");
  // each branch settles to a label, so the one that loses the race never rejects unhandled
  const notice = frame.locator(".frame-notice").waitFor({ timeout: 10_000 }).then(() => "notice", () => null);
  const busted = page.waitForURL(base, { timeout: 10_000 }).then(() => "busted", () => null);
  const outcome = (await Promise.race([notice, busted])) ?? (await notice) ?? (await busted)
    ?? `neither; url ${page.url()}; errors ${errors.join(" / ")}`;
  if (outcome === "notice") {
    // the usual result: the sandbox stops the frame from taking over the window
    assert.match((await frame.locator(".frame-notice p").textContent()) ?? "", /own tab/);
    assert.equal(await frame.locator("#pw").count(), 0, "the app must not load inside a frame");
  } else {
    // some engines let the frame replace the attacker's page: then FrostKey runs on its own
    assert.equal(outcome, "busted");
    await page.waitForSelector("html[data-ready]");
    assert.equal(await page.evaluate(() => window.top === window.self), true);
  }
  await ctx.close();
});

test("without JavaScript the page says so, and shows nothing else", async () => {
  const ctx = await browser.newContext({ javaScriptEnabled: false, viewport: { width: 360, height: 640 } });
  const page = await ctx.newPage();
  await page.goto(base);
  const notice = page.locator("noscript .frame-notice");
  assert.ok(await notice.isVisible());
  const box = (await notice.boundingBox())!;
  assert.ok(box.y >= 0 && box.y + box.height <= 640 && box.x >= 0 && box.x + box.width <= 360, JSON.stringify(box));
  assert.equal(await page.locator("#pw").isVisible(), false);
  await ctx.close();
});

test("service worker serves fresh content when online (network first)", async () => {
  const { ctx, page } = await open();
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  assert.ok(await page.evaluate(() => navigator.serviceWorker.controller !== null), "page should be controlled");
  // the page's CSP blocks fetch(), so use navigations, which also go through the service worker
  await page.goto(`${base}__time`);
  const a = await page.textContent("body");
  await page.goto(`${base}__time`);
  const b = await page.textContent("body");
  assert.ok(a && b);
  assert.notEqual(a, b, "second visit must come from the network, not the cache");
  await ctx.close();
});

test("works offline after the first visit", async () => {
  const { ctx, page } = await open();
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.waitForTimeout(500);
  await ctx.setOffline(true);
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  await page.click("[data-tab='passphrase']");
  await page.click("#pp-no");
  await page.selectOption("#pp-lang", "tr");
  await page.waitForFunction(() => document.getElementById("pp-list")?.textContent === "2,113 words");
  // encryption offline needs the worker and the vendored Argon2 from the cache
  await page.click("[data-tab='encrypt']");
  await page.fill("#enc-in", "çevrimdışı");
  await page.fill("#enc-pw", "pw");
  await page.click("#enc-btn");
  await page.waitForFunction(() => (document.getElementById("enc-out") as HTMLTextAreaElement).value.startsWith("FK2."), null, { timeout: 30_000 });
  await ctx.close();
});
