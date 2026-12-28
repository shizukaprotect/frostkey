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
import { FOLDER, answers, cases, mistakes } from "../helpers/wycheproof.ts";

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
    if (req.url === "/__chat.html") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end('<!doctype html><title>chat</title><textarea id="a"></textarea><input id="p" type="password"><div id="e" contenteditable>x</div><script>seen=[];addEventListener("paste",e=>seen.push(e.clipboardData.getData("text/plain")),true);addEventListener("input",e=>seen.push(e.target.value??e.target.textContent),true)</script>');
      return;
    }
    if (req.url === "/__share.html") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end('<!doctype html><title>share</title><form action="share" method="post" enctype="multipart/form-data"><input name="title"><input name="text"><input type="file" name="files"><button>go</button></form>');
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

/** Every tool; each is a section with its own address. */
const TOOLS = ["strength", "generate", "passphrase", "otp", "encrypt", "sign", "split", "photo", "cert", "doc", "vault", "send", "page", "leak", "link", "scan", "convert", "hash", "jwt", "key", "selftest", "qr", "random"] as const;
async function go(page: Page, tool: (typeof TOOLS)[number] | "home"): Promise<void> {
  await page.evaluate((id) => { location.hash = id; }, tool);
  await page.waitForSelector(`#${tool}:not([hidden])`);
}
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
  // Firefox reports a request that is cut off because the page moves on; every other error counts
  page.on("console", (m) => { if (m.type() === "error" && !/A ServiceWorker intercepted the request and encountered an unexpected error/.test(m.text())) errors.push(m.text()); });
  await page.goto(base + path);
  if (!path.startsWith("__")) await page.waitForSelector("html[data-ready]");
  return { ctx, page, errors, external };
}

test("loads without errors and makes no outside requests", async () => {
  const { ctx, page, errors, external } = await open("#strength");
  await page.fill("#pw", "password");
  assert.equal(await page.textContent("#pw-label"), "very weak");
  assert.match((await page.textContent("#gen-out")) ?? "", /^.{20}$/);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});

test("personal facts make the meter flag a password built from them", async () => {
  const { ctx, page, errors } = await open("#strength");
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
  const { ctx, page, errors } = await open("#strength", { serviceWorkers: "block" });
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

test("a file is locked with an age key pair made on the page, and opened with its key file", async () => {
  const { ctx, page, errors, external } = await open("#encrypt");
  const status = (text: string): Promise<unknown> =>
    page.waitForFunction((s) => document.getElementById("file-status")?.textContent?.includes(s), text, { timeout: 20_000 });
  const original = join(tmp, "anahtarli.txt");
  await writeFile(original, "yalnızca sana ❄\n");
  await page.setInputFiles("#file-in", original);
  assert.equal(await page.isVisible("#file-lock"), false, "only age files have keys");
  await page.selectOption("#file-format", "age");
  assert.equal(await page.isVisible("#file-pw"), true);
  await page.selectOption("#file-lock", "keys");
  assert.equal(await page.isVisible("#file-pw"), false);
  await page.click("#file-btn");
  await status("an age public key is required");
  assert.equal(await page.getAttribute("#file-key", "aria-invalid"), "true");

  const [saved] = await Promise.all([page.waitForEvent("download", { timeout: 20_000 }), page.click("#file-new-key")]);
  assert.match(saved.suggestedFilename(), /^age-key-[a-z0-9]{8}\.txt$/);
  const keyPath = join(tmp, "age-key.txt");
  await saved.saveAs(keyPath);
  const keyText = await readFile(keyPath, "utf8");
  assert.match(keyText, /^AGE-SECRET-KEY-1[A-Z0-9]{58}$/m);
  assert.match(await page.inputValue("#file-key"), /^age1[a-z0-9]{58}\n$/);
  const [enc] = await Promise.all([page.waitForEvent("download", { timeout: 30_000 }), page.click("#file-btn")]);
  assert.equal(enc.suggestedFilename(), "anahtarli.txt.age");
  const encPath = join(tmp, "anahtarli.txt.age");
  await enc.saveAs(encPath);

  await page.setInputFiles("#file-in", encPath);
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Decrypt & download");
  assert.deepEqual([await page.isVisible("#file-key"), await page.isVisible("#file-pw"), await page.isVisible("#file-new-key")], [true, false, false]);
  assert.equal(await page.inputValue("#file-key"), "", "public keys do not stay in the private key's field");
  await page.fill("#file-key", keyText.match(/age1[a-z0-9]+/)![0]);
  await page.click("#file-btn");
  await status("that is a public key");
  await page.fill("#file-key", keyText);
  const [dec] = await Promise.all([page.waitForEvent("download", { timeout: 30_000 }), page.click("#file-btn")]);
  const outPath = join(tmp, "anahtarli-out.txt");
  await dec.saveAs(outPath);
  assert.equal(await readFile(outPath, "utf8"), "yalnızca sana ❄\n");

  await page.setInputFiles("#file-in", original);
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Encrypt & download");
  assert.equal(await page.inputValue("#file-key"), "", "a private key does not stay among the public ones");
  assert.deepEqual([errors, external], [[], []]);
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
  await page.waitForFunction(() => document.querySelector("#st-out li") && !document.getElementById("st-btn")!.hasAttribute("aria-disabled"), null, { timeout: 120_000 });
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

test("passphrase: a word list that loads slowly does not interrupt a search", async () => {
  const { ctx, page, errors } = await open("#passphrase");
  let release = (): void => {};
  const held = new Promise<void>((done) => { release = done; });
  await ctx.route("**/wordlists/tr.js", async (route) => { await held; await route.continue(); });
  await page.click("#pp-no");
  await page.waitForSelector("#pp-chips button");
  await page.selectOption("#pp-lang", "tr");
  await page.locator("#pp-search").pressSequentially("yıl");
  release();
  await page.waitForFunction(() => document.getElementById("pp-list")!.textContent === "2,113 words");
  assert.equal(await page.evaluate(() => document.activeElement?.id), "pp-search");
  await page.keyboard.type("dız");
  assert.equal(await page.inputValue("#pp-search"), "yıldız");
  await page.click("#pp-chips button:text-is('yıldız')");
  assert.deepEqual(errors, []);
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
  const { ctx, page, errors } = await open("#strength");
  await page.click(".lang button[data-lang='tr']");
  assert.equal(await page.getAttribute("html", "lang"), "tr");
  assert.equal(await page.textContent("#home [data-tool=strength] b"), "Güç");
  await page.fill("#pw", "password");
  assert.equal(await page.textContent("#pw-label"), "çok zayıf");
  assert.match((await page.textContent("#pw-notes")) ?? "", /en sık kullanılan/);
  await page.waitForLoadState("networkidle"); // the word lists: Firefox reports a request that a reload cuts off
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  assert.equal(await page.textContent("#home [data-tool=passphrase] b"), "Parola cümlesi");
  await page.click(".lang button[data-lang='en']");
  assert.equal(await page.textContent("#home [data-tool=passphrase] b"), "Passphrase");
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
  assert.match((await page.textContent(".lead"))!, /hesap istemez/);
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
    await go(page, "selftest");
    await selfTest(page);
    assert.ok((await overflow()) <= 0, `${locale}: self-test is ${await overflow()}px too wide`);
    assert.deepEqual(errors, []);
    await ctx.close();
  }
});

const focused = (page: Page): Promise<string> => page.evaluate(() => document.activeElement?.id || document.activeElement?.tagName || "");
/** Keeps what the page copies in window.__copied; not every engine lets a test read the clipboard. */
const fakeClipboard = (ctx: BrowserContext): Promise<unknown> => ctx.addInitScript(() => {
  const w = window as unknown as { __copied: string[] };
  w.__copied = [];
  Object.defineProperty(navigator, "clipboard", { value: { writeText: async (s: string) => { w.__copied.push(s); }, readText: async () => "" } });
});
/** Records every text a status line gets: a screen reader reads out each of them. */
const listen = (page: Page, id: string): Promise<void> => page.evaluate((i) => {
  const said: string[] = [];
  (window as unknown as Record<string, unknown>)[`__said-${i}`] = said;
  const el = document.getElementById(i)!;
  new MutationObserver(() => { if (el.textContent) said.push(el.textContent); }).observe(el, { childList: true, characterData: true, subtree: true });
}, id);
const heard = (page: Page, id: string): Promise<string[]> => page.evaluate((i) => (window as unknown as Record<string, string[]>)[`__said-${i}`]!, id);

test("start page: stars, the menu, addresses and the Back button", async () => {
  const { ctx, page, errors } = await open("", { locale: "tr-TR" });
  const cards = () => page.locator("#home [data-tool]").evaluateAll((all) => all.map((c) => (c as HTMLElement).dataset["tool"]));
  const menu = await page.locator("#menu a").evaluateAll((all) => all.map((a) => (a as HTMLAnchorElement).hash.slice(1)));
  assert.deepEqual([...await cards()].sort(), [...TOOLS].sort(), "every section has a card, and every card a section");
  assert.deepEqual([...menu].sort(), [...TOOLS].sort());
  await page.click("#home [data-tool=generate] a");
  await page.waitForSelector("#generate:not([hidden])");
  assert.equal(await focused(page), "generate");
  assert.equal(await page.title(), "Şifre üretici · FrostKey");
  assert.equal(await page.textContent("#menu [aria-current=page]"), "Şifre üretici");
  assert.equal(await page.textContent("#crumb"), "Parolalar");
  await page.goBack();
  await page.waitForSelector("#home:not([hidden])");
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("href")), "#generate", "back where one came from");
  await page.click("#home [data-tool=split] .star");
  assert.equal((await cards())[0], "split");
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  assert.equal((await cards())[0], "split", "stars are remembered");
  await page.goto(`${base}#no-such-tool`);
  assert.ok(await page.isVisible("#home"));
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("find a tool: with the keyboard, without Turkish letters, from anywhere", async () => {
  const { ctx, page, errors } = await open("#jwt", { locale: "tr-TR" });
  const names = () => page.locator("#palette-list b").allTextContents();
  await page.keyboard.press("Control+k");
  assert.equal(await focused(page), "palette-in");
  assert.equal((await names()).length, TOOLS.length);
  await page.keyboard.type("SIFRE URET");
  assert.deepEqual(await names(), ["Şifre üretici"]);
  await page.keyboard.press("Enter");
  await page.waitForSelector("#generate:not([hidden])");
  assert.equal(await page.isVisible("#palette"), false);
  await page.keyboard.press("/");
  await page.keyboard.type("dosya");
  assert.equal(await page.getAttribute("#palette-in", "aria-activedescendant"), await page.getAttribute("#palette-list [aria-selected=true]", "id"));
  const [, second] = await page.locator("#palette-list li").evaluateAll((all) => all.map((li) => li.id.replace("find-", "")));
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await page.waitForSelector(`#${second}:not([hidden])`);
  await page.click(".find");
  await page.keyboard.type("zzz");
  assert.ok(await page.isVisible("#palette-none"));
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape"); // a search field may take the first one to empty itself
  assert.equal(await page.isVisible("#palette"), false);
  await go(page, "hash");
  await page.fill("#hash-in", "");
  await page.locator("#hash-in").pressSequentially("a/b");
  assert.equal(await page.inputValue("#hash-in"), "a/b", "a slash in a text field is a slash");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("on a phone the menu opens, leads somewhere and closes", async () => {
  const { ctx, page, errors } = await open("", { viewport: { width: 390, height: 780 } });
  assert.equal(await page.isVisible("#menu"), false);
  await page.click("#menu-open");
  await page.waitForSelector("#menu a >> visible=true");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => getComputedStyle(document.getElementById("side")!).visibility === "hidden");
  assert.equal(await focused(page), "menu-open");
  await page.click("#menu-open");
  await page.click("#menu a[href='#key']");
  await page.waitForSelector("#key:not([hidden])");
  await page.waitForFunction(() => getComputedStyle(document.getElementById("side")!).visibility === "hidden");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("light and dark: follows the system until the button is used", async () => {
  const { ctx, page, errors } = await open("", { colorScheme: "light" });
  const theme = () => page.getAttribute("html", "data-theme");
  assert.equal(await theme(), "light");
  await page.emulateMedia({ colorScheme: "dark" });
  await page.waitForFunction(() => document.documentElement.dataset["theme"] === "dark");
  await page.click("#theme");
  assert.equal(await theme(), "light");
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  assert.equal(await theme(), "light", "remembered");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("QR code: text, a Wi-Fi network, saving, and one printed page per part", async () => {
  const { ctx, page, errors } = await open("#qr", {}, (c) => c.addInitScript(() => { window.print = () => { (window as unknown as { __printed: string[] }).__printed = [...document.querySelectorAll("#print section h2")].map((h) => h.textContent!); }; }));
  assert.equal(await page.isVisible("#qr-save"), false, "nothing to save yet");
  await page.fill("#qr-in", "https://example.com/");
  assert.match((await page.textContent("#qr-status"))!, /25 × 25/);
  const [png] = await Promise.all([page.waitForEvent("download"), page.click("#qr-png")]);
  assert.equal((await readFile((await png.path())!)).subarray(1, 4).toString(), "PNG");
  const [svg] = await Promise.all([page.waitForEvent("download"), page.click("#qr-svg")]);
  assert.match((await readFile((await svg.path())!)).toString(), /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  await page.fill("#qr-in", "a".repeat(3000));
  assert.match((await page.textContent("#qr-status"))!, /too long/);
  assert.equal(await page.getAttribute("#qr-in", "aria-invalid"), "true");
  await page.selectOption("#qr-kind", "wifi");
  assert.equal(await page.locator("#qr-out svg").count(), 0);
  await page.fill("#qr-wifi-name", "Ev");
  assert.equal(await page.locator("#qr-out svg").count(), 1);

  await go(page, "split");
  await page.fill("#split-in", "secret");
  await page.click("#split-btn");
  await page.click("#split-print");
  assert.deepEqual(await page.evaluate(() => (window as unknown as { __printed: string[] }).__printed), [1, 2, 3, 4, 5].map((n) => `FrostKey: Part ${n} of 5`));
  const part = (await page.locator("#split-out .part").first().textContent())!;
  await page.locator("#split-out li").first().getByRole("button", { name: /^QR code/ }).click();
  await page.waitForSelector("#qr:not([hidden])");
  assert.equal((await page.inputValue("#qr-in")).toLowerCase(), part);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("two-step code: right at a known time, moves on, and leaves with the page", async () => {
  const { ctx, page, errors } = await open("#otp");
  await page.clock.install({ time: new Date(1_111_111_100_000) });
  await page.fill("#otp-in", "otpauth://totp/ACME:ada?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=ACME");
  await page.waitForFunction(() => document.getElementById("otp-code")!.textContent === "0708 1804"); // RFC 6238 appendix B
  assert.equal(await page.textContent("#otp-next"), "1405 0471");
  assert.match((await page.textContent("#otp-status"))!, /^ACME, ada$/);
  assert.equal(await page.isDisabled("#otp-digits"), true, "the link says it all");
  await page.clock.runFor(12_000);
  await page.waitForFunction(() => document.getElementById("otp-code")!.textContent === "1405 0471");
  await page.click("#otp-qr");
  await page.waitForSelector("#qr:not([hidden])");
  assert.match(await page.inputValue("#qr-in"), /^otpauth:\/\/totp\/ACME:ada\?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME&digits=8$/);
  await go(page, "otp");
  await page.fill("#otp-in", "hello 018");
  assert.match((await page.textContent("#otp-status"))!, /Base32/);
  assert.equal(await page.isVisible("#otp-out"), false);
  assert.ok(!(await page.evaluate(() => JSON.stringify(localStorage))).includes("GEZDG"));
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  assert.equal(await page.inputValue("#otp-in"), "");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("sign files: a new key signs, the check finds a changed file", async () => {
  const { ctx, page, errors } = await open("#sign");
  const status = (id: string, text: RegExp): Promise<unknown> =>
    page.waitForFunction(([el, re]) => new RegExp(re!).test(document.getElementById(el!)!.textContent!), [id, text.source], { timeout: 60_000 });
  await page.click("#signkey-btn");
  await status("signkey-status", /password is required/);
  await page.fill("#signkey-pw", "çok gizli");
  const [saved] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), page.click("#signkey-btn")]);
  assert.match(saved.suggestedFilename(), /^frostkey-[0-9A-F]{16}\.key$/);
  const keyPath = join(tmp, "imza.key");
  await saved.saveAs(keyPath);
  const publicKey = (await page.textContent("#signkey-rows span"))!;
  assert.match(publicKey, /^RW/);
  assert.equal(await page.inputValue("#signkey-pw"), "");

  const file = { name: "sürüm-1.zip", mimeType: "application/zip", buffer: Buffer.alloc(5_000_000, 7) };
  await page.setInputFiles("#sign-file", file);
  await page.setInputFiles("#sign-key", keyPath);
  await page.fill("#sign-pw", "yanlış");
  await page.click("#sign-btn");
  await status("sign-status", /wrong password/);
  await page.fill("#sign-pw", "çok gizli");
  const [sig] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), page.click("#sign-btn")]);
  assert.equal(sig.suggestedFilename(), "sürüm-1.zip.minisig");
  const sigPath = join(tmp, "imza.minisig");
  await sig.saveAs(sigPath);

  await page.setInputFiles("#check-file", file);
  await page.setInputFiles("#check-sig", sigPath);
  await page.fill("#check-key", publicKey);
  await page.click("#check-btn");
  await status("check-status", /The signature is right .*file:sürüm-1\.zip/);
  file.buffer[4_999_999] = 8;
  await page.setInputFiles("#check-file", file);
  await page.click("#check-btn");
  await status("check-status", /does not match/);
  assert.match((await page.getAttribute("#check-status", "class"))!, /err/);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("convert: guesses, goes on with the result, and points to other tools", async () => {
  const { ctx, page, errors } = await open("#convert");
  const row = (name: string): Promise<string | null> => page.locator("#conv-out tr", { has: page.locator(`th:text-is("${name}")`) }).locator("span").textContent();
  await page.fill("#conv-in", "NjM2MTY2YzM="); // Base64 of hex
  assert.equal(await page.textContent("#conv-status"), "Looks like: Base64");
  assert.equal(await row("Text"), "636166c3");
  await page.fill("#conv-in", Buffer.from("436166c3a9 ".trim()).toString("base64"));
  await page.click("#conv-next");
  assert.equal(await page.textContent("#conv-status"), "Looks like: hex");
  assert.equal(await row("Text"), "Café");
  assert.equal(await row("URL"), "Caf%C3%A9");
  await page.fill("#conv-in", "1700000000");
  assert.equal(await row("UTC"), "2023-11-14T22:13:20.000Z");
  await page.selectOption("#conv-from", "base32");
  assert.match((await page.textContent("#conv-status"))!, /not valid base32/);
  await page.selectOption("#conv-from", "guess");
  await page.fill("#conv-in", "eyJhbGciOiJub25lIn0.e30.");
  await page.click("#conv-tool");
  await page.waitForSelector("#jwt:not([hidden])");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("clean photos: says what was found, and saves a photo that still opens", async () => {
  const { ctx, page, errors } = await open("#photo");
  const plain = Buffer.from(await page.evaluate(async () => {
    const c = Object.assign(document.createElement("canvas"), { width: 40, height: 20 });
    c.getContext("2d")!.fillRect(0, 0, 20, 20);
    return c.toDataURL("image/jpeg").split(",")[1]!;
  }), "base64");
  const comment = Buffer.from("secret");
  const buffer = Buffer.concat([plain.subarray(0, 2), Buffer.from([0xff, 0xfe, 0, comment.length + 2]), comment, plain.subarray(2), Buffer.from("a video")]);
  await page.setInputFiles("#photo-in", [{ name: "IMG_2026.jpg", mimeType: "image/jpeg", buffer }, { name: "a.heic", mimeType: "image/heic", buffer: Buffer.from("....ftypheic") }]);
  await page.waitForFunction(() => document.querySelectorAll("#photo-out li").length === 2);
  assert.equal(await page.textContent("#photo-status"), "1 of 2 cleaned");
  assert.match((await page.textContent("#photo-out li:first-child"))!, /Removed: attached video or data, other data/);
  assert.match((await page.textContent("#photo-out li:last-child"))!, /only JPEG/);
  const [saved] = await Promise.all([page.waitForEvent("download"), page.click("#photo-out button")]);
  assert.equal(saved.suggestedFilename(), "photo-1.jpg");
  const clean = await readFile((await saved.path())!);
  assert.ok(!clean.includes("secret") && !clean.includes("video"));
  const size = await page.evaluate(async (bytes) => {
    const b = await createImageBitmap(new Blob([Uint8Array.from(bytes)], { type: "image/jpeg" }));
    return [b.width, b.height];
  }, [...clean]);
  assert.deepEqual(size, [40, 20]);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("read a QR code: a picture, the camera, and on to the tool for it", async () => {
  const { ctx, page, errors } = await open("#qr");
  const picture = async (text: string): Promise<string> => {
    await go(page, "qr");
    await page.fill("#qr-in", text);
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#qr-png")]);
    return (await dl.path())!;
  };
  const read = (text: string): Promise<unknown> => page.waitForFunction((want) => (document.getElementById("scan-out") as HTMLTextAreaElement).value === want, text);
  const secret = "otpauth://totp/a?secret=GEZDGNBVGY3TQOJQ";
  const buffer = await readFile(await picture(secret));
  await go(page, "scan");
  await page.setInputFiles("#scan-file", { name: "a.png", mimeType: "image/png", buffer });
  await read(secret);
  await page.click("#scan-tool");
  await page.waitForSelector("#otp-out:not([hidden])");
  await go(page, "scan");
  await page.setInputFiles("#scan-file", { name: "a.txt", mimeType: "text/plain", buffer: Buffer.from("x") });
  await page.waitForFunction(() => /cannot open/.test(document.getElementById("scan-status")!.textContent!));

  // a camera that looks at a page with the code
  const works = await page.evaluate(async (b64) => {
    const canvas = Object.assign(document.createElement("canvas"), { width: 640, height: 480 });
    if (!canvas.captureStream || !navigator.mediaDevices) return false;
    const image = await createImageBitmap(new Blob([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], { type: "image/png" }));
    const pen = canvas.getContext("2d")!;
    setInterval(() => { pen.fillStyle = "#889"; pen.fillRect(0, 0, 640, 480); pen.setTransform(0.95, 0.2, -0.2, 0.95, 200, 40); pen.drawImage(image, 0, 0, 320, 320); pen.resetTransform(); }, 50);
    const stream = canvas.captureStream(20);
    navigator.mediaDevices.getUserMedia = async () => stream;
    (window as unknown as { cam: MediaStream }).cam = stream;
    return true;
  }, (await readFile(await picture("https://example.com/a"))).toString("base64"));
  if (works && browser.browserType().name() !== "webkit") { // the test build of WebKit does not play such a stream
    await go(page, "scan");
    await page.click("#scan-camera");
    await read("https://example.com/a");
    assert.equal(await page.textContent("#scan-status"), "A link to example.com");
    assert.equal(await page.evaluate(() => (window as unknown as { cam: MediaStream }).cam.getTracks()[0]!.readyState), "ended", "the camera is off again");
  }
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("check a link: a message, with the warnings next to each link", async () => {
  const { ctx, page, errors, external } = await open("#link");
  await page.fill("#link-in", "Kargonuz bekliyor: https://paypal.com.odeme-onay.xyz/a?utm_source=sms ve www.example.com.");
  assert.equal(await page.textContent("#link-status"), "Be careful: 1 of 2 suspicious");
  assert.equal(await page.textContent("#link-out li:first-child .host b"), "odeme-onay.xyz");
  assert.match((await page.textContent("#link-out > li:first-child"))!, /Shows the name paypal\.com.*https:\/\/paypal\.com\.odeme-onay\.xyz\/a/);
  assert.match((await page.textContent("#link-out > li:last-child"))!, /Nothing stands out/);
  await page.fill("#link-in", "<img src=x onerror=alert(1)>");
  assert.equal(await page.textContent("#link-status"), "No link found.");
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});

test("find leaked keys: finds them, and the copy has none", async () => {
  const { ctx, page, errors } = await open("#leak");
  const secret = ["Kx7", "vQ2m", "Zt9L", "pR4w", "Yb8N"].join("");
  await page.setInputFiles("#leak-file", { name: "app.env", mimeType: "text/plain", buffer: Buffer.from(`PORT=80\nDB_PASSWORD="${secret}"\nurl=postgres://bob:${secret}@db.host.io/x\n`) });
  await page.waitForFunction(() => document.getElementById("leak-status")!.textContent === "Found: 2");
  assert.ok(!(await page.textContent("#leak-out"))!.includes(secret));
  const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#leak-download")]);
  assert.equal(dl.suggestedFilename(), "app-clean.env");
  assert.equal(await readFile((await dl.path())!, "utf8"), 'PORT=80\nDB_PASSWORD="[removed]"\nurl=postgres://bob:[removed]@db.host.io/x\n');
  await page.fill("#leak-in", "nothing here, only words");
  await page.waitForFunction(() => document.getElementById("leak-status")!.textContent === "No key found.");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("locked page: opens by itself with the password, and with no other", async () => {
  const { ctx, page, errors } = await open("#page");
  await page.click("#page-btn");
  await page.waitForFunction(() => /write a note/.test(document.getElementById("page-status")!.textContent!));
  const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");
  await page.fill("#page-note", "gizli not <b>❄</b>");
  await page.setInputFiles("#page-file", { name: "resim.png", mimeType: "image/png", buffer: png });
  await page.fill("#page-title", "Ada <i>için</i>");
  await page.fill("#page-hint", "bilinen yer");
  await page.fill("#page-pw", "uzun bir parola cümlesi 42");
  const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), page.click("#page-btn")]);
  const path = join(tmp, "kilitli.html");
  await dl.saveAs(path);
  assert.ok(!(await readFile(path, "utf8")).includes("gizli not"));

  // from the disk, as the other person would open it
  const other = await ctx.newPage(), seen: string[] = [];
  other.on("pageerror", (e) => seen.push(e.message));
  other.on("console", (m) => { if (m.type() === "error") seen.push(m.text()); });
  await other.goto(`file://${path}`);
  assert.equal(await other.textContent("h1"), "Ada <i>için</i>");
  await other.fill("#p", "uzun bir parola cümlesi 43");
  await other.click("#b");
  await other.waitForFunction(() => /Wrong password/.test(document.getElementById("s")!.textContent!), null, { timeout: 60_000 });
  await other.fill("#p", "uzun bir parola cümlesi 42");
  await other.click("#b");
  await other.waitForSelector("#n:not([hidden])", { timeout: 60_000 });
  assert.equal(await other.textContent("#n"), "gizli not <b>❄</b>");
  await other.waitForFunction(() => document.querySelector("img")!.naturalWidth === 1);
  const [saved] = await Promise.all([other.waitForEvent("download"), other.click("#l")]);
  assert.equal(saved.suggestedFilename(), "resim.png");
  assert.deepEqual(await readFile((await saved.path())!), png);
  assert.deepEqual(seen, []);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("read a certificate: a chain, its problems and the host name", async () => {
  const { ctx, page, errors } = await open("#cert");
  const { chain } = JSON.parse(await readFile(new URL("../fixtures/certs.json", import.meta.url), "utf8")) as { chain: string };
  await page.fill("#cert-in", chain);
  await page.waitForFunction(() => document.querySelectorAll("#cert-out > li").length === 2);
  assert.match((await page.textContent("#cert-out > li:first-child"))!, /Signature checked with.*FrostKey test root/);
  await page.fill("#cert-host", "https://a.b.example.org/x");
  await page.waitForFunction(() => /Not valid for/.test(document.getElementById("cert-out")!.textContent!));
  await page.fill("#cert-in", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----");
  await page.waitForFunction(() => /malformed/.test(document.getElementById("cert-status")!.textContent!));
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("check a document: a macro file and a PDF", async () => {
  const { ctx, page, errors } = await open("#doc");
  const docs = JSON.parse(await readFile(new URL("../fixtures/docs.json", import.meta.url), "utf8")) as Record<string, string>;
  const give = async (name: string): Promise<void> => {
    await page.setInputFiles("#doc-file", { name, mimeType: "application/octet-stream", buffer: Buffer.from(docs[name]!, "base64") });
    await page.waitForFunction(() => /careful|nothing/.test(document.getElementById("doc-status")!.textContent!));
  };
  await give("remote.docx");
  assert.equal(await page.textContent("#doc-status"), "Word: be careful");
  assert.match((await page.textContent("#doc-notes"))!, /template.*http:\/\/bad\.example\/a\.dotm/);
  await give("script.pdf");
  assert.match((await page.textContent("#doc-notes"))!, /JavaScript/);
  await page.click("#doc-links");
  await page.waitForSelector("#link:not([hidden])");
  assert.match(await page.inputValue("#link-in"), /example\.com/);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("open a vault: search, show, two-step code, lock", async () => {
  const { ctx, page, errors, external } = await open("#vault");
  const vaults = JSON.parse(await readFile(new URL("../fixtures/vaults.json", import.meta.url), "utf8")) as Record<string, string>;
  const status = (text: RegExp): Promise<unknown> => page.waitForFunction((re) => new RegExp(re).test(document.getElementById("vault-status")!.textContent!), text.source, { timeout: 60_000 });
  for (const name of ["v4", "v3"]) {
    await page.setInputFiles("#vault-file", { name: "a.kdbx", mimeType: "application/octet-stream", buffer: Buffer.from(vaults[name]!, "base64") });
    await page.fill("#vault-pw", "wrong one");
    await page.click("#vault-btn");
    await status(/wrong password/);
    await page.fill("#vault-pw", ["çok", "gizli"].join(" "));
    await page.press("#vault-pw", "Enter");
    await page.waitForSelector("#vault-open:not([hidden])", { timeout: 60_000 });
    assert.equal(await page.textContent("#vault-count"), "Entries: 5");
    await page.waitForSelector("#vault-report:not([hidden])");
    assert.equal(await page.textContent("#vault-score"), "2 of 3");
    await page.click("#vault-issues [data-issue=weak]");
    assert.equal(await page.textContent("#vault-count"), "Entries: 1");
    await page.click("#vault-issues [data-issue=weak]");
    assert.equal(await page.textContent("#vault-count"), "Entries: 5");
    await page.fill("#vault-find", "IS post");
    assert.equal(await page.textContent("#vault-count"), "Entries: 1");
    assert.ok(!(await page.textContent("#vault"))!.includes("p2"), "a closed entry has no password in the page");
    await page.click("#vault-out summary");
    const line = page.locator("#vault-out tr", { hasText: "Password" });
    assert.match((await line.textContent())!, /••••/);
    await line.getByRole("button", { name: "Show" }).click();
    assert.equal(await line.locator(".value").textContent(), "p2");
    if (name === "v3") {
      await page.locator("#vault-out").getByRole("button", { name: "Two-step code" }).click();
      await page.waitForSelector("#otp-out:not([hidden])");
      await go(page, "vault");
    }
    await page.click("#vault-lock");
    assert.equal(await page.isVisible("#vault-open"), false);
    assert.equal(await page.locator("#vault-out li").count(), 0);
  }
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});

test("drop it here: files and texts are recognised, and go on to their tool", async () => {
  const { ctx, page, errors, external } = await open();
  const fixture = async (file: string, key: string): Promise<Buffer> => Buffer.from((JSON.parse(await readFile(new URL(`../fixtures/${file}.json`, import.meta.url), "utf8")) as Record<string, string>)[key]!, "base64");
  const give = (...files: [string, Buffer][]): Promise<void> => page.setInputFiles("#any-file", files.map(([name, buffer]) => ({ name, mimeType: "application/octet-stream", buffer })));
  await give(["a.jpg", await fixture("photos", "jpg")], ["b.docx", await fixture("docs", "remote.docx")], ["c.kdbx", await fixture("vaults", "v4")], ["d.exe", Buffer.from("MZ\0\0")]);
  await page.waitForFunction(() => document.querySelectorAll("#any-out > li").length === 4);
  const text = (n: number): Promise<string | null> => page.locator("#any-out > li").nth(n).textContent();
  assert.match((await text(0))!, /photo.*Contains: place, date, device/);
  assert.match((await text(1))!, /document.*bad\.example\/a\.dotm/);
  assert.match((await text(2))!, /password vault/);
  assert.match((await text(3))!, /program/);
  await page.locator("#any-out > li").nth(0).getByRole("button", { name: "Clean photos" }).click();
  await page.waitForFunction(() => /Removed: place/.test(document.getElementById("photo-out")!.textContent!));
  await go(page, "home");
  await page.locator("#any-out > li").nth(2).getByRole("button", { name: "Open a vault" }).click();
  assert.equal(await page.evaluate(() => (document.getElementById("vault-file") as HTMLInputElement).files![0]!.name), "c.kdbx");
  await go(page, "home");
  await page.fill("#any-in", "Kargo: https://paypa1.com/x");
  await page.waitForFunction(() => /Imitates paypal/.test(document.getElementById("any-out")!.textContent!));
  await page.fill("#any-in", "eyJhbGciOiJub25lIn0.e30.");
  await page.getByRole("button", { name: "JWT", exact: true }).click();
  assert.equal(await page.inputValue("#jwt-in"), "eyJhbGciOiJub25lIn0.e30.");
  await go(page, "home");
  await page.fill("#any-in", "");
  await page.waitForFunction(() => !document.querySelector("#any-out > li"));
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});

test("shared from another app: the service worker hands it to the page, once", async () => {
  const { ctx, page, errors, external } = await open();
  await page.waitForFunction(() => !!navigator.serviceWorker.controller);
  // stands in for the share menu of Android, which sends the same form
  const share = async (text: string, file?: { name: string; mimeType: string; buffer: Buffer }): Promise<void> => {
    await page.goto(`${base}__share.html`);
    await page.fill("[name=text]", text);
    if (file) await page.setInputFiles("[name=files]", file);
    await page.click("button");
    await page.waitForSelector("html[data-ready]");
  };
  await share("", { name: "a.exe", mimeType: "application/octet-stream", buffer: Buffer.from("MZ\0\0") });
  await page.waitForFunction(() => /a\.exe program/.test(document.getElementById("any-out")!.textContent!));
  assert.equal(new URL(page.url()).hash, "", "a reload does not ask for it again");
  await share("Bak: https://paypa1.com/a");
  await page.waitForFunction(() => /Imitates paypal/.test(document.getElementById("any-out")!.textContent!));
  await page.goto(`${base}#shared=${"0".repeat(32)}`);
  await page.reload();
  await page.waitForSelector("html[data-ready]");
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});

test("send to a device: two browsers, two codes, files both ways", async () => {
  const a = await open("#send"), b = await open("#send");
  await a.page.click("#send-new");
  await a.page.waitForSelector("#send-code:not([hidden])");
  // each device reads the picture on the screen of the other
  const codeOn = async (page: Page): Promise<string> => {
    const { readQr } = await import("../../src/qr-read.ts");
    const png = await page.locator("#send-qr svg").screenshot();
    const { width, height, data } = await page.evaluate(async (b64) => {
      const image = await createImageBitmap(new Blob([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], { type: "image/png" }));
      const c = Object.assign(document.createElement("canvas"), { width: image.width, height: image.height }), pen = c.getContext("2d")!;
      pen.drawImage(image, 0, 0);
      return { width: c.width, height: c.height, data: [...pen.getImageData(0, 0, c.width, c.height).data] };
    }, png.toString("base64"));
    return readQr({ width, height, data: Uint8Array.from(data) })!;
  };
  const link = await codeOn(a.page);
  assert.ok(link.startsWith(`${base}#send=FKS1.`), link.slice(0, 60));
  await b.page.goto(link);
  await b.page.waitForSelector("#send-code:not([hidden])");
  assert.equal(new URL(b.page.url()).hash, "#send", "the code does not stay in the address");
  const answer = await codeOn(b.page);
  await new Promise((ok) => setTimeout(ok, 15_000)); // people are not this fast
  await a.page.fill("#send-in", "FKS1.nonsense-nonsense");
  await a.page.waitForFunction(() => /not a code/.test(document.getElementById("send-status")!.textContent!));
  if (ENGINE === "webkit") { // the test build of WebKit connects nothing, not even with the browser's own handshake
    for (const { ctx } of [a, b]) await ctx.close();
    return;
  }
  await a.page.fill("#send-in", answer);
  for (const { page } of [a, b]) await page.waitForSelector("#send-live:not([hidden])", { timeout: 60_000 });

  const big = Buffer.alloc(9_000_001, "frost");
  await a.page.setInputFiles("#send-file", [{ name: "büyük.bin", mimeType: "application/octet-stream", buffer: big }, { name: "boş.txt", mimeType: "text/plain", buffer: Buffer.alloc(0) }]);
  await b.page.waitForFunction(() => document.querySelectorAll("#send-list button").length === 2, null, { timeout: 60_000 });
  const [saved] = await Promise.all([b.page.waitForEvent("download"), b.page.locator("#send-list li", { hasText: "büyük.bin" }).getByRole("button").click()]);
  assert.equal(saved.suggestedFilename(), "büyük.bin");
  assert.ok(big.equals(await readFile((await saved.path())!)));
  await b.page.fill("#send-text", "selam ❄");
  await b.page.click("#send-text-btn");
  await a.page.waitForFunction(() => /selam ❄/.test(document.getElementById("send-list")!.textContent!));
  await b.page.click("#send-stop");
  await a.page.waitForFunction(() => /closed/.test(document.getElementById("send-status")!.textContent!), null, { timeout: 60_000 });
  for (const { errors, external, ctx } of [a, b]) { assert.deepEqual(errors, []); assert.deepEqual(external, []); await ctx.close(); }
});

test("Paste Guard: the page sees nothing before the person has decided", { skip: ENGINE !== "chromium" && "extensions load only in Chromium here" }, async () => {
  const path = join(ROOT, "_extension/unpacked"), own = process.env["CHROME_PATH"];
  const ctx = await chromium.launchPersistentContext(await mkdtemp(join(tmpdir(), "guard-")), {
    ...(own ? { executablePath: own } : { channel: "chromium" }), headless: true, locale: "en-US", permissions: ["clipboard-read", "clipboard-write"],
    args: ["--no-sandbox", "--lang=en-US", `--disable-extensions-except=${path}`, `--load-extension=${path}`],
  });
  const page = await ctx.newPage();
  await page.goto(`${base}__chat.html`);
  const secret = `DB_PASSWORD="${["Kx7vQ2m", "Zt9LpR4", "wYb8N"].join("")}"`, seen = (): Promise<string[]> => page.evaluate(() => (window as unknown as { seen: string[] }).seen);
  const paste = async (id: string, text: string): Promise<void> => {
    await page.evaluate((t) => navigator.clipboard.writeText(t), text);
    await page.click(id);
    await page.keyboard.press("Control+V");
    await new Promise((ok) => setTimeout(ok, 400));
  };
  await paste("#a", "only words");
  assert.equal(await page.inputValue("#a"), "only words");
  await page.fill("#a", "");
  await page.evaluate(() => { (window as unknown as { seen: string[] }).seen.length = 0; });
  await paste("#a", secret);
  assert.deepEqual(await seen(), [], "nothing yet");
  await page.keyboard.press("Enter"); // the first button: without the findings
  await page.waitForFunction(() => (document.getElementById("a") as HTMLTextAreaElement).value !== "");
  assert.equal(await page.inputValue("#a"), 'DB_PASSWORD="[removed]"');
  await paste("#a", secret);
  await page.keyboard.press("Escape");
  await paste("#e", secret);
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => /removed/.test(document.getElementById("e")!.textContent!));
  assert.ok(!(await seen()).some((x) => x.includes("Kx7v")), "the page never had it");
  await paste("#p", secret);
  assert.equal(await page.inputValue("#p"), secret, "password fields are left alone");
  await ctx.close();
});

test("random keys: every kind has the right form", async () => {
  const { ctx, page, errors } = await open("#random");
  for (const [kind, form] of Object.entries({ uuid4: /^[0-9a-f-]{14}4[0-9a-f]{3}-[89ab][0-9a-f-]{16}$/, uuid7: /^[0-9a-f-]{14}7[0-9a-f]{3}-[89ab][0-9a-f-]{16}$/, "hex-256": /^[0-9a-f]{64}$/, "base64-512": /^[\w+/]{86}==$/, "base64url-256": /^[\w-]{43}$/ })) {
    await page.selectOption("#random-kind", kind);
    const values = await page.locator("#random-out td span").allTextContents();
    assert.equal(new Set(values).size, 3);
    for (const v of values) assert.match(v, form);
  }
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("keyboard: hashes and fingerprints can be copied, and a second press keeps the button's label", async () => {
  const { ctx, page, errors } = await open("#hash", {}, async (c) => { await fakeClipboard(c); });
  const copied = () => page.evaluate(() => (window as unknown as { __copied: string[] }).__copied.at(-1));
  await page.fill("#hash-in", "abc");
  await page.waitForFunction(() => /ba7816bf/.test(document.getElementById("hash-out")!.textContent!));
  await page.getByRole("button", { name: "Copy SHA-256" }).press("Enter");
  await page.waitForFunction(() => document.getElementById("announce")!.textContent === "Copied");
  assert.equal(await copied(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  await go(page, "key");
  await checkKeys(page, JSON.stringify(P256_JWK));
  await page.getByRole("button", { name: "Copy Thumbprint (RFC 7638)" }).press("Enter");
  await page.waitForFunction(() => (window as unknown as { __copied: string[] }).__copied.length === 2);
  assert.equal(await copied(), await page.locator("#key-out .hashes td span").first().textContent());

  await go(page, "generate");
  await page.focus("#gen-copy");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => /^Copied/.test(document.getElementById("gen-copy")!.textContent!));
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.getElementById("gen-copy")!.textContent === "Copy", null, { timeout: 10_000 });
  await page.waitForTimeout(3200); // the first press must not bring the message back
  assert.equal(await page.textContent("#gen-copy"), "Copy");
  assert.equal(await page.getAttribute("#gen-copy", "aria-label"), null);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("keyboard: the focus never falls back to the page", async () => {
  const { ctx, page, errors } = await open("#selftest");
  const press = async (id: string): Promise<void> => { await page.focus(id); await page.keyboard.press("Enter"); };
  await listen(page, "st-status");
  await press("#st-btn");
  await page.waitForSelector("#st-out li");
  assert.equal(await focused(page), "st-btn", "while it runs");
  await page.keyboard.press("Enter"); // ignored: it is already running
  await page.waitForFunction(() => !document.getElementById("st-btn")!.hasAttribute("aria-disabled"), null, { timeout: 120_000 });
  assert.equal(await focused(page), "st-btn", "when it is done");
  const said = await heard(page, "st-status");
  assert.equal(said.length, 2, said.join(" / ")); // running, result
  assert.match(said[0]!, /^Running/);

  await go(page, "passphrase");
  await press("#pp-yes");
  assert.equal(await focused(page), "pp-file-title");
  await press("#pp-file-back");
  assert.equal(await focused(page), "pp-ask");
  await press("#pp-no");
  await page.waitForSelector("#pp-main:not([hidden])");
  assert.equal(await focused(page), "pp-lang");
  await press("#pp-change");
  assert.equal(await focused(page), "pp-ask");
  await press("#pp-no");
  await page.waitForSelector("#pp-main:not([hidden])");

  const word = () => page.evaluate(() => `${document.activeElement?.closest(".chips")?.id} ${document.activeElement?.textContent}`);
  const names = await page.locator("#pp-chips button").evaluateAll((all) => all.slice(0, 2).map((b) => b.textContent));
  for (const [i, name] of names.entries()) {
    await page.locator("#pp-chips button").nth(i).press("Enter");
    assert.equal(await word(), `pp-chips ${name}`);
  }
  await page.locator("#pp-picked button").nth(0).press("Enter");
  assert.equal(await word(), `pp-picked ${names[1]}`, "on to the next pick");
  await page.keyboard.press("Enter");
  assert.equal(await focused(page), "pp-picked-count", "after the last one");
  await page.locator("#pp-chips button").nth(0).press("Enter");
  await press("#pp-clear");
  assert.equal(await focused(page), "pp-picked-count");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("keyboard: every control shows where the focus is", async () => {
  for (const tab of ["home", ...TOOLS] as const) {
    const { ctx, page, errors } = await open(`#${tab}`); // no mouse click before, so the focus counts as visible
    if (tab === "passphrase") {
      await page.focus("#pp-no");
      await page.keyboard.press("Enter");
      await page.waitForSelector("#pp-main:not([hidden])");
    }
    const missing = await page.evaluate((id) => {
      const out: string[] = [];
      for (const el of document.querySelectorAll<HTMLElement>(`#side :is(a, button), #bar a, #${id} :is(a, button, input, select, textarea, summary)`)) {
        if (!el.offsetParent || (el.tagName !== "SUMMARY" && el.closest("details:not([open])")) || (el as HTMLButtonElement).disabled || (el.closest(".chips") && el.previousElementSibling)) continue;
        const border = getComputedStyle(el).borderColor;
        el.focus();
        const st = getComputedStyle(el.closest(".drop") ?? el);
        const ring = st.outlineStyle !== "none" && parseFloat(st.outlineWidth) >= 2 && !/, 0\)$|^transparent$/.test(st.outlineColor);
        if (!ring && getComputedStyle(el).borderColor === border) out.push(`${el.tagName.toLowerCase()}#${el.id}`);
      }
      return out;
    }, tab);
    assert.deepEqual(missing, [], tab);
    assert.deepEqual(errors, []);
    await ctx.close();
  }
});

test("screen reader: an error belongs to its field until the field is edited", async () => {
  const { ctx, page, errors } = await open("#key");
  const error = (id: string) => page.evaluate((i) => {
    const el = document.getElementById(i)!;
    return el.getAttribute("aria-invalid") === "true" ? document.getElementById(el.getAttribute("aria-describedby")!)!.textContent : null;
  }, id);
  await checkKeys(page, "not a key");
  assert.match((await error("key-in"))!, /not a public key/);
  await page.fill("#key-in", JSON.stringify(P256_JWK));
  assert.equal(await error("key-in"), null);
  assert.equal(await page.getAttribute("#key-in", "aria-describedby"), null);

  await go(page, "strength");
  await page.click("#pwned-btn");
  assert.match((await error("pw"))!, /Type a password/);
  await page.fill("#pw", "x");
  assert.equal(await error("pw"), null);

  await go(page, "encrypt");
  await page.click("#enc-btn");
  assert.match((await error("enc-pw"))!, /Enter a password/);
  await page.fill("#enc-pw", "demo123");
  assert.equal(await error("enc-pw"), null);
  await page.fill("#enc-in", "not encrypted");
  await page.click("#dec-btn");
  await page.waitForFunction(() => document.getElementById("enc-in")!.hasAttribute("aria-invalid"));
  assert.match((await error("enc-in"))!, /not a FrostKey payload/);
  assert.equal(await error("enc-pw"), null);

  await go(page, "jwt");
  await page.fill("#jwt-in", "a.b");
  assert.match((await error("jwt-in"))!, /three dot-separated parts/);
  await page.waitForFunction(() => /three dot-separated/.test(document.getElementById("announce")!.textContent!));
  const part = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  await page.fill("#jwt-in", `${part({ alg: "HS256" })}.${part({ sub: "1" })}.AAAA`);
  assert.equal(await error("jwt-in"), null);
  await page.click("#jwt-verify");
  await page.waitForFunction(() => document.getElementById("jwt-key")!.hasAttribute("aria-invalid"));
  assert.match((await error("jwt-key"))!, /enter the secret/);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("screen reader: progress and typing do not flood the status lines", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  const file = join(tmp, "progress.bin");
  await writeFile(file, Buffer.alloc(6 * 1024 * 1024));
  await page.setInputFiles("#file-in", file);
  await page.fill("#file-pw", "demo123");
  await page.waitForFunction(() => !(document.getElementById("file-btn") as HTMLButtonElement).disabled);
  await listen(page, "file-status");
  await listen(page, "file-progress");
  await page.focus("#file-btn");
  await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), page.keyboard.press("Enter")]);
  await page.waitForFunction(() => /^Encrypted/.test(document.getElementById("file-status")!.textContent!));
  assert.equal((await heard(page, "file-status")).length, 2, (await heard(page, "file-status")).join(" / "));
  assert.ok((await heard(page, "file-progress")).some((s) => /%$/.test(s)), "the percentage is still shown");
  assert.equal(await focused(page), "file-btn");

  await go(page, "strength");
  await listen(page, "announce");
  await page.locator("#pw").pressSequentially("password");
  await page.waitForFunction(() => document.getElementById("announce")!.textContent, null, { timeout: 10_000 });
  assert.deepEqual(await heard(page, "announce"), ["Rating: very weak. Crack time: instant."]);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("screen reader: words carry their own language, whatever the interface speaks", async () => {
  const { ctx, page, errors } = await open("#passphrase");
  await page.click("#pp-no");
  await page.selectOption("#pp-lang", "tr");
  await page.waitForFunction(() => document.getElementById("pp-list")!.textContent === "2,113 words");
  assert.equal(await page.getAttribute("html", "lang"), "en");
  for (const id of ["#pp-out", "#pp-chips"]) assert.equal(await page.getAttribute(id, "lang"), "tr", id);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("320 px wide (400% zoom): no sideways scrolling, and nothing to press is under 24 px", async () => {
  for (const locale of ["en-US", "tr-TR"]) {
    const { ctx, page, errors } = await open("", { viewport: { width: 320, height: 640 }, locale }, async (c) => { await fakeClipboard(c); });
    for (const tab of ["home", ...TOOLS] as const) {
      await go(page, tab);
      if (tab === "generate") await page.click("#gen-copy"); // its label becomes a sentence
      if (tab === "passphrase") {
        await page.click("#pp-no");
        await page.waitForSelector("#pp-chips button");
        await page.click("#pp-copy");
      }
      if (tab === "key") await checkKeys(page, MIXED_JWKS);
      if (tab === "selftest") await selfTest(page);
      const problems = await page.evaluate((where) => {
        const width = document.documentElement.clientWidth, wide = document.documentElement.scrollWidth - width;
        // name what sticks out, or the message says nothing about where to look
        const past = [...document.querySelectorAll<HTMLElement>("body *")].filter((el) => el.getBoundingClientRect().right > width);
        const out = wide > 0 ? [`${where}: ${wide}px too wide: ${past.map((el) => `${el.tagName.toLowerCase()}#${el.id}.${el.className} to ${el.getBoundingClientRect().right}`).join(", ")}`] : [];
        for (const el of document.querySelectorAll<HTMLElement>("button, select, summary, textarea, input:not([type=checkbox], [type=file]), .checks label, .drop, label.file")) {
          const r = el.getBoundingClientRect();
          if (el.offsetParent && (r.width < 24 || r.height < 24)) out.push(`${el.tagName.toLowerCase()}#${el.id} "${el.textContent!.trim().slice(0, 12)}" ${r.width}x${r.height}`);
        }
        return out;
      }, `${locale}/${tab}`);
      assert.deepEqual(problems, []);
    }
    assert.deepEqual(errors, []);
    await ctx.close();
  }
});

test("accessibility: every field has a name and text meets WCAG AA contrast", async () => {
  for (const lang of ["en", "tr"] as const) {
    const { ctx, page, errors } = await open("", { locale: lang === "tr" ? "tr-TR" : "en-US", colorScheme: lang === "tr" ? "dark" : "light" });
    for (const tab of ["home", ...TOOLS] as const) {
      await go(page, tab);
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
          if ((el as HTMLInputElement).placeholder) {
            const a = lum(rgb(getComputedStyle(el, "::placeholder").color)), b = lum(bgOf(el));
            const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
            if (ratio < 4.5) out.push(`${ratio.toFixed(2)}:1 placeholder of #${el.id}`);
          }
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
  await go(page, "jwt");
  await page.fill("#jwt-key", "hmac secret");
  await go(page, "key");
  await page.fill("#key-in", "pasted by mistake");
  await go(page, "otp");
  await page.click("#otp-show"); // shown as text, it must be cleared all the same
  await page.fill("#otp-in", "MZXW6YTB");
  await go(page, "split");
  await page.fill("#split-in", "to be split");
  await page.click("#split-btn");
  const kept = (await page.locator("#split-out .part").allTextContents()).slice(0, 3).join("\n");
  await page.fill("#join-in", kept);
  await page.click("#join-btn");
  assert.equal(await page.inputValue("#join-out"), "to be split");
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
  assert.equal(await page.locator("#split-out li").count(), 0, "the parts are gone too");
  for (const id of ["#enc-pw", "#file-pw", "#jwt-key", "#key-in", "#otp-in", "#split-in", "#join-in", "#join-out"]) assert.equal(await page.inputValue(id), "", id);
  assert.match((await page.textContent("#enc-status"))!, /cleared after 5 minutes/);
  assert.deepEqual(errors, []);
  await ctx.close();
});

// axe-core (devDependency) checks WCAG 2.2 A/AA rules on every tool, in both languages.
let axePath: string | undefined;
try { axePath = createRequire(import.meta.url).resolve("axe-core/axe.min.js"); } catch { /* not installed */ }
test("axe-core finds no WCAG A/AA violations", { skip: !axePath && "axe-core is not installed" }, async () => {
  for (const locale of ["en-US", "tr-TR"]) {
    // bypassCSP only lets the test inject axe. WebKit still applies the page's Trusted Types rule to
    // axe's own DOM writes, so this test (about accessibility, not the CSP) gets the page without
    // it; the Trusted Types test above checks the real policy in every engine.
    const { ctx, page, errors } = await open("", { locale, colorScheme: locale === "tr-TR" ? "dark" : "light", bypassCSP: true, serviceWorkers: "block" }, (c) => c.route(base, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, body: (await res.text()).replace("; require-trusted-types-for 'script'; trusted-types frostkey", "") });
    }));
    await page.addScriptTag({ path: axePath! });
    for (const tab of ["home", ...TOOLS] as const) {
      await go(page, tab);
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
  await go(page, "passphrase");
  await page.click("#pp-no");
  await page.selectOption("#pp-lang", "tr");
  await page.waitForFunction(() => document.getElementById("pp-list")?.textContent === "2,113 words");
  // encryption offline needs the worker and the vendored Argon2 from the cache
  await go(page, "encrypt");
  await page.fill("#enc-in", "çevrimdışı");
  await page.fill("#enc-pw", "pw");
  await page.click("#enc-btn");
  await page.waitForFunction(() => (document.getElementById("enc-out") as HTMLTextAreaElement).value.startsWith("FK2."), null, { timeout: 30_000 });
  await ctx.close();
});

test("a quantum-safe key pair locks and opens an age file", async () => {
  const { ctx, page, errors } = await open("#encrypt");
  const original = join(tmp, "kuantum.txt");
  await writeFile(original, "yarın da kapalı ❄\n");
  await page.setInputFiles("#file-in", original);
  await page.selectOption("#file-format", "age");
  await page.selectOption("#file-lock", "keys");
  await page.check("#file-new-key-pq");
  const [saved] = await Promise.all([page.waitForEvent("download", { timeout: 20_000 }), page.click("#file-new-key")]);
  assert.match(saved.suggestedFilename(), /^age-key-[a-z0-9]{8}\.txt$/);
  const keyPath = join(tmp, "pq-key.txt");
  await saved.saveAs(keyPath);
  const keyText = await readFile(keyPath, "utf8");
  assert.match(keyText, /^AGE-SECRET-KEY-PQ-1[A-Z0-9]{58}$/m);
  assert.match(await page.inputValue("#file-key"), /^age1pq1[a-z0-9]{1952}\n$/);
  const [enc] = await Promise.all([page.waitForEvent("download", { timeout: 30_000 }), page.click("#file-btn")]);
  const encPath = join(tmp, "kuantum.txt.age");
  await enc.saveAs(encPath);
  assert.match(await readFile(encPath, "latin1"), /^age-encryption\.org\/v1\n-> mlkem768x25519 /);
  await page.setInputFiles("#file-in", encPath);
  await page.waitForFunction(() => document.getElementById("file-btn")?.textContent === "Decrypt & download");
  await page.fill("#file-key", keyText);
  const [dec] = await Promise.all([page.waitForEvent("download", { timeout: 30_000 }), page.click("#file-btn")]);
  const outPath = join(tmp, "kuantum-out.txt");
  await dec.saveAs(outPath);
  assert.equal(await readFile(outPath, "utf8"), "yarın da kapalı ❄\n");
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("refuses Wycheproof's forged tokens, keys and ciphertexts in this engine", { skip: FOLDER ? false : "WYCHEPROOF is not set" }, async () => {
  const { ctx, page, errors } = await open();
  const at = (path: string) => `${base}dist/${path}`;
  const all = cases();
  const got = await page.evaluate(answers, {
    cases: all,
    from: {
      core: at("core.js"), ageKeys: at("age-keys.js"), mlkem: at("mlkem.js"), chacha: at("vendor/noble-ciphers/chacha.js"),
      hkdf: at("vendor/noble-hashes/hkdf.js"), hmac: at("vendor/noble-hashes/hmac.js"), sha2: at("vendor/noble-hashes/sha2.js"),
    },
  });
  assert.deepEqual(mistakes(all, got), []);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("a key file is split into part files, and enough of them open it again", async () => {
  const { ctx, page, errors, external } = await open("#split");
  const key = "# created: 2026-12-28\n# public key: age1example\nAGE-SECRET-KEY-1EXAMPLE\n";
  await page.setInputFiles("#split-file", { name: "key.txt", mimeType: "text/plain", buffer: Buffer.from(key) });
  await page.waitForFunction(() => (document.getElementById("split-in") as HTMLTextAreaElement).value !== "");
  await page.selectOption("#split-total", "4");
  assert.equal(await page.locator("#split-needed option").count(), 3, "never more than there are parts");
  await page.selectOption("#split-needed", "2");
  await page.click("#split-btn");
  assert.match((await page.textContent("#split-status"))!, /^4 parts, 2 needed/);
  const files: { name: string; mimeType: string; buffer: Buffer }[] = [];
  for (const i of [3, 1]) {
    const [dl] = await Promise.all([page.waitForEvent("download"), page.locator("#split-out li").nth(i).getByRole("button", { name: /^Save/ }).click()]);
    assert.equal(dl.suggestedFilename(), `frostkey-part-${i + 1}-of-4.txt`);
    files.push({ name: dl.suggestedFilename(), mimeType: "text/plain", buffer: await readFile((await dl.path())!) });
  }
  assert.ok(files[0]!.buffer.toString().split("\n").every((line) => line.startsWith("#") || line.length <= 64));

  await page.setInputFiles("#join-file", files[0]!);
  await page.waitForFunction(() => (document.getElementById("join-in") as HTMLTextAreaElement).value !== "");
  await page.click("#join-btn");
  assert.match((await page.textContent("#join-status"))!, /1 of 2/);
  assert.equal(await page.isVisible("#join-result"), false);
  await page.fill("#join-in", "");
  await page.setInputFiles("#join-file", files);
  await page.waitForFunction(() => (document.getElementById("join-in") as HTMLTextAreaElement).value !== "");
  await page.click("#join-btn");
  assert.equal(await page.inputValue("#join-out"), key);

  await page.fill("#split-in", "changed");
  assert.equal(await page.locator("#split-out li").count(), 0, "old parts must not stay next to a new secret");
  await page.setInputFiles("#split-file", { name: "photo.jpg", mimeType: "image/jpeg", buffer: Buffer.from([0xff, 0xd8, 0xff]) });
  await page.waitForFunction(() => /not plain text/.test(document.getElementById("split-status")!.textContent!));
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await ctx.close();
});
