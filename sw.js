// @ts-check
/// <reference lib="webworker" />
// FrostKey service worker: makes the app installable and fully usable offline.
// Network first: when online, every same-origin GET goes to the network (so a security fix is
// live on the very next load) and the cache is refreshed; offline, or if the network takes more
// than 4 seconds, the cached copy is served. Cross-origin requests (the opt-in breach check) are
// never cached or touched.
//
// It also streams large downloads for browsers without the File System Access API (Firefox,
// Safari): the page sends the output chunk by chunk over a MessageChannel and the worker answers
// a request for dist/__download/<id> with a streaming response, so the file goes to disk as it is
// produced instead of being held in memory. If the page aborts, the stream errors and the browser
// discards the partial download.

const CACHE = "frostkey-v1.26.0";
const NETWORK_TIMEOUT_MS = 4000;
const SHELL = [
  "./",
  "index.html",
  "src/style.css",
  "fonts/dmsans.woff",
  "icons/logo.svg",
  "dist/boot.js",
  "dist/app.js",
  "dist/ui.js",
  "dist/home.js",
  "dist/palette.js",
  "dist/theme.js",
  "dist/qr.js",
  "dist/qr-ui.js",
  "dist/base32.js",
  "dist/signal.js",
  "dist/transfer.js",
  "dist/camera.js",
  "dist/send-ui.js",
  "dist/audit.js",
  "dist/any.js",
  "dist/any-ui.js",
  "dist/vault.js",
  "dist/vault-ui.js",
  "dist/streams.js",
  "dist/doc.js",
  "dist/doc-ui.js",
  "dist/ole.js",
  "dist/zip.js",
  "dist/cert.js",
  "dist/cert-ui.js",
  "dist/page.js",
  "dist/page-ui.js",
  "dist/leak.js",
  "dist/leak-ui.js",
  "dist/leak-names.js",
  "dist/leak-rules.js",
  "dist/leak-model.js",
  "dist/link.js",
  "dist/link-ui.js",
  "dist/qr-read.js",
  "dist/scan-ui.js",
  "dist/strip.js",
  "dist/photo-ui.js",
  "dist/convert.js",
  "dist/convert-ui.js",
  "dist/sign.js",
  "dist/sign-ui.js",
  "dist/otp.js",
  "dist/otp-ui.js",
  "dist/random.js",
  "dist/random-ui.js",
  "dist/core.js",
  "dist/bytes.js",
  "dist/keys.js",
  "dist/selftest.js",
  "dist/passphrase.js",
  "dist/i18n.js",
  "dist/kdf.js",
  "dist/files.js",
  "dist/age.js",
  "dist/age-keys.js",
  "dist/mlkem.js",
  "dist/shares.js",
  "dist/strength.js",
  "dist/trusted.js",
  "dist/kdf-worker.js",
  "dist/wordlists/en.js",
  "dist/wordlists/tr.js",
  "manifest.webmanifest",
  "icons/favicon.svg",
  "icons/icon-192.png",
  "icons/icon-512.png",
];

// What another app shared waits here for the page that is about to open. Only in memory: it may be private.
/** @type {Map<string, { files: File[], text: string }>} */
const shares = new Map();

const sw = /** @type {ServiceWorkerGlobalScope} */ (/** @type {unknown} */ (self));

/** @type {Map<string, { name: string, port: MessagePort }>} */
const downloads = new Map();

sw.addEventListener("message", (event) => {
  const msg = event.data;
  if (msg && msg.type === "shared" && event.ports[0]) {
    event.ports[0].postMessage(shares.get(String(msg.id)) ?? null);
    shares.delete(String(msg.id));
    return;
  }
  // "ping" messages need no answer: receiving them keeps the worker alive during a long download
  if (msg && msg.type === "download" && typeof msg.id === "string" && /^[0-9a-f]{32}$/.test(msg.id) && event.ports[0]) {
    const port = event.ports[0];
    downloads.set(msg.id, { name: String(msg.name || "download"), port });
    port.postMessage({ type: "ready" });
  }
});

/** @param {{ name: string, port: MessagePort }} dl */
function streamDownload({ name, port }) {
  const stream = new ReadableStream({
    start(controller) {
      port.onmessage = (e) => {
        const msg = e.data;
        if (msg.type === "chunk") controller.enqueue(new Uint8Array(msg.data));
        else if (msg.type === "end") { controller.close(); port.close(); }
        else if (msg.type === "abort") { controller.error(new Error("aborted")); port.close(); }
      };
    },
    pull() { port.postMessage({ type: "pull" }); },
    cancel() { port.postMessage({ type: "cancel" }); port.close(); },
  }, { highWaterMark: 4 });
  const ascii = name.replace(/[^A-Za-z0-9._ -]/g, "_");
  return new Response(stream, {
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`,
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "sandbox",
    },
  });
}

sw.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    // vendored dependencies are listed by the build (scripts/vendor.mjs)
    const vendor = await fetch("dist/vendor/files.json").then((r) => (r.ok ? r.json() : [])).catch(() => []);
    await cache.addAll([...SHELL, "dist/vendor/files.json", ...vendor]);
    await sw.skipWaiting();
  })());
});

sw.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) if (key !== CACHE) await caches.delete(key);
    await sw.clients.claim();
  })());
});

sw.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method === "POST" && new URL(req.url).href === new URL("share", sw.registration.scope).href) {
    event.respondWith(receiveShare(req));
    return;
  }
  if (req.method !== "GET" || new URL(req.url).origin !== sw.location.origin) return;
  const dl = /\/dist\/__download\/([0-9a-f]{32})$/.exec(new URL(req.url).pathname);
  if (dl) {
    const entry = downloads.get(dl[1] ?? "");
    downloads.delete(dl[1] ?? "");
    event.respondWith(entry ? streamDownload(entry) : new Response("Not found", { status: 404 }));
    return;
  }
  event.respondWith(networkFirst(req).catch(() => fetch(req)));
});

/** The share menu of Android sends a form here (see share_target in the manifest). @param {Request} req */
async function receiveShare(req) {
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
  try {
    const form = await req.formData();
    const text = ["title", "text", "url"].map((name) => form.get(name)).filter((v, i, all) => typeof v === "string" && v && all.indexOf(v) === i).join("\n");
    const files = /** @type {File[]} */ (form.getAll("files").filter((f) => typeof f !== "string" && f.size));
    shares.clear();
    // a title that only repeats the name of the file says nothing
    shares.set(id, { files, text: files.length ? "" : text });
    setTimeout(() => shares.delete(id), 60_000);
  } catch { /* the page says that nothing arrived */ }
  return Response.redirect(new URL(`./#shared=${id}`, sw.registration.scope).href, 303);
}

/** @param {Request} req */
async function networkFirst(req) {
  const cache = await caches.open(CACHE);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), NETWORK_TIMEOUT_MS);
  try {
    // a navigation Request cannot be re-created with an init object, so rebuild it from its URL
    const net = req.mode === "navigate"
      ? new Request(req.url, { signal: ctrl.signal, credentials: "same-origin", redirect: "follow" })
      : new Request(req, { signal: ctrl.signal });
    const res = await fetch(net);
    // a failed cache write (quota, worker being replaced) must not fail the response
    if (res.ok && res.type === "basic") await cache.put(req, res.clone()).catch(() => {});
    return res;
  } catch {
    const cached = await cache.match(req, { ignoreSearch: req.mode === "navigate" })
      ?? (req.mode === "navigate" ? await cache.match("index.html") : undefined);
    return cached ?? new Response("Offline", { status: 503, statusText: "Offline" });
  } finally {
    clearTimeout(timer);
  }
}
