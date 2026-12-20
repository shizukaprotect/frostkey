// @ts-check
/// <reference lib="webworker" />
// FrostKey service worker: makes the app installable and fully usable offline.
// Same-origin GET requests are answered from the cache at once and refreshed in the
// background (stale-while-revalidate), so a new deploy reaches users on their next visit.
// Cross-origin requests (the opt-in breach check) are never cached or touched.

const CACHE = "frostkey-v1.4.0";
const SHELL = [
  "./",
  "index.html",
  "src/style.css",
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
    const cached = await cache.match(req, { ignoreSearch: req.mode === "navigate" })
      ?? (req.mode === "navigate" ? await cache.match("index.html") : undefined);
    const fresh = fetch(req).then((res) => {
      if (res.ok && res.type === "basic") cache.put(req, res.clone());
      return res;
    }).catch(() => undefined);
    if (cached) { event.waitUntil(fresh); return cached; }
    return (await fresh) ?? new Response("Offline", { status: 503, statusText: "Offline" });
  })());
});
