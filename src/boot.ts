// Entry point. Refuses to run inside a frame (clickjacking defence): GitHub Pages cannot send
// `frame-ancestors` / `X-Frame-Options` headers, and `frame-ancestors` is ignored in a <meta> CSP.
// The page stays hidden (html.framecheck) until this check passes; when framed, the app is never
// loaded and the frame shows only a link to open FrostKey in its own tab.

function isFramed(): boolean {
  try {
    return window.top !== window.self;
  } catch {
    return true; // cross-origin parent: we cannot even compare
  }
}

if (isFramed()) {
  const tr = navigator.languages?.some((l) => l.toLowerCase().startsWith("tr"));
  document.documentElement.lang = tr ? "tr" : "en";
  const box = document.createElement("div");
  box.className = "frame-notice";
  const p = document.createElement("p");
  p.textContent = tr
    ? "FrostKey başka bir sayfanın içinde açıldı. Güvenliğin için yalnızca kendi sekmesinde çalışır."
    : "FrostKey was opened inside another page. For your safety it only works in its own tab.";
  const a = Object.assign(document.createElement("a"), {
    href: location.href, target: "_blank", rel: "noopener noreferrer",
    textContent: tr ? "FrostKey'i yeni sekmede aç" : "Open FrostKey in a new tab",
  });
  box.append(p, a);
  document.body.replaceChildren(box);
  document.documentElement.classList.remove("framecheck");
  try { window.top!.location.replace(location.href); } catch { /* sandboxed or cross-origin: the notice stays */ }
} else {
  try {
    await import("./app.ts");
  } finally {
    // reveal the page only once it is interactive
    document.documentElement.classList.remove("framecheck");
    document.documentElement.dataset["ready"] = "1";
  }
}

export {};
