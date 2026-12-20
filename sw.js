// @ts-check
/// <reference lib="webworker" />
// FrostKey service worker: makes the app installable and fully usable offline.
// Network first: when online, every same-origin GET goes to the network (so a security fix is
// live on the very next load) and the cache is refreshed; offline, or if the network takes more
// than 4 seconds, the cached copy is served. Cross-origin requests (the opt-in breach check) are
// never cached or touched.

const CACHE = "frostkey-v1.5.0";
const NETWORK_TIMEOUT_MS = 4000;
const SHELL = [
  "./",
  "index.html",
  "src/style.css",
  "dist/boot.js",
  "dist/app.js",
  "dist/core.js",
  "dist/passphrase.js",
  "dist/i18n.js",
  "dist/kdf.js",
  "dist/files.js",
  "dist/kdf-worker.js",
  "dist/wordlists/en.js",
  "dist/wordlists/tr.js",
  "manifest.webmanifest",
  "icons/icon-192.png",
  "icons/icon-512.png",
];

const sw = /** @type {ServiceWorkerGlobalScope} */ (/** @type {unknown} */ (self));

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
  if (req.method !== "GET" || new URL(req.url).origin !== sw.location.origin) return;
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), NETWORK_TIMEOUT_MS);
    try {
      // a navigation Request cannot be re-created with an init object, so rebuild it from its URL
      const net = req.mode === "navigate"
        ? new Request(req.url, { signal: ctrl.signal, credentials: "same-origin", redirect: "follow" })
        : new Request(req, { signal: ctrl.signal });
      const res = await fetch(net);
      if (res.ok && res.type === "basic") await cache.put(req, res.clone());
      return res;
    } catch {
      const cached = await cache.match(req, { ignoreSearch: req.mode === "navigate" })
        ?? (req.mode === "navigate" ? await cache.match("index.html") : undefined);
      return cached ?? new Response("Offline", { status: 503, statusText: "Offline" });
    } finally {
      clearTimeout(timer);
    }
  })());
});
