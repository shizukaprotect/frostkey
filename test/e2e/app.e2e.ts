// End-to-end tests: the built app in a real Chromium, served from a local static server.
// Run with `npm run test:e2e` (builds first). Set CHROME_PATH to use an installed Chrome
// instead of Playwright's own Chromium.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { readFile, writeFile, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join, normalize } from "node:path";
import { chromium, type Browser, type BrowserContext, type Page } from "playwright";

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
      res.end('<!doctype html><title>evil</title><iframe id="f" src="/" sandbox="allow-scripts allow-same-origin" width="800" height="600"></iframe>');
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
  browser = await chromium.launch(process.env["CHROME_PATH"] ? { executablePath: process.env["CHROME_PATH"], args: ["--no-sandbox"] } : {});
  tmp = await mkdtemp(join(tmpdir(), "frostkey-e2e-"));
});

after(async () => {
  await browser?.close();
  await new Promise((ok) => server?.close(ok));
});

/** New context + page; fails the test on any page error or console error, and on any request leaving localhost. */
async function open(path = "", opts: Parameters<Browser["newContext"]>[0] = {}): Promise<{ ctx: BrowserContext; page: Page; errors: string[]; external: string[] }> {
  const ctx = await browser.newContext({ acceptDownloads: true, locale: "en-US", ...opts });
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

test("breach check sends only a 5-character prefix, and only on click", async () => {
  const { ctx, page, errors } = await open();
  const hits: string[] = [];
  await ctx.route("https://api.pwnedpasswords.com/**", async (route) => {
    hits.push(route.request().url());
    await route.fulfill({ status: 200, body: "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\nAAAA:0", headers: { "access-control-allow-origin": "*" } });
  });
  await page.fill("#pw", "password");
  await page.waitForTimeout(300);
  assert.deepEqual(hits, []);
  await page.click("#pwned-btn");
  await page.waitForFunction(() => document.getElementById("pwned-out")?.textContent?.includes("42"));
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
  assert.equal(await page.textContent("#pp-picked-count"), "Picked 1 / 6");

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

test("refuses to run inside a frame (clickjacking)", async () => {
  const { ctx, page } = await open("__framed.html");
  const frame = page.frameLocator("#f");
  await frame.locator(".frame-notice").waitFor({ timeout: 10_000 });
  assert.match((await frame.locator(".frame-notice p").textContent()) ?? "", /own tab/);
  assert.equal(await frame.locator("#pw").count(), 0, "the app must not load inside a frame");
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
  await page.waitForFunction(() => document.getElementById("pp-list")?.textContent === "2,127 words");
  // encryption offline needs the worker and the vendored Argon2 from the cache
  await page.click("[data-tab='encrypt']");
  await page.fill("#enc-in", "çevrimdışı");
  await page.fill("#enc-pw", "pw");
  await page.click("#enc-btn");
  await page.waitForFunction(() => (document.getElementById("enc-out") as HTMLTextAreaElement).value.startsWith("FK2."), null, { timeout: 30_000 });
  await ctx.close();
});
