// The "Find leaked keys" tool: shows what should not be shared, and makes a copy without it.
import { lang, t } from "./i18n.ts";
import type { Leak } from "./leak.ts";
import { $, copy, download, errText, setStatus } from "./ui.ts";

const field = $<HTMLTextAreaElement>("leak-in");
const MAX = 5_000_000;
let name = "", leaks: Leak[] = [], text = "", safe = "", run = 0;
let timer: ReturnType<typeof setTimeout> | undefined;

/** The rules carry English names; the words that repeat are translated. */
const WORDS_TR: [RegExp, string][] = [
  [/^Secret-looking value$/, "Gizli olabilecek bir değer"], [/^High-entropy value assigned to a secret-looking name$/, "Gizli bir ada atanmış rastgele değer"], [/^Private key \(PEM\)$/, "Özel anahtar (PEM)"],
  [/^PuTTY private key file$/, "PuTTY özel anahtar dosyası"], [/^Password in a connection URL$/, "Bağlantı adresindeki parola"], [/^Password in a SQL statement$/, "SQL komutundaki parola"], [/^Password passed to curl -u$/, "curl komutundaki parola"],
  [/^HTTP Basic credentials.*/, "HTTP Basic kullanıcı adı ve parolası"], [/^Registry credentials in (an? )?(.+) file$/, "$2 dosyasındaki giriş bilgisi"],
  [/personal access token/i, "kişisel erişim jetonu"], [/access token/i, "erişim jetonu"], [/refresh token/i, "yenileme jetonu"], [/\btoken\b/i, "jetonu"], [/client secret/i, "istemci sırrı"], [/client ID/i, "istemci kimliği"], [/private key/i, "özel anahtarı"],
  [/secret key/i, "gizli anahtarı"], [/access key ID/i, "erişim anahtarı kimliği"], [/access key/i, "erişim anahtarı"], [/API key/i, "API anahtarı"], [/\bkey\b/i, "anahtarı"], [/\bpassword\b/i, "parolası"], [/\bsecret\b/i, "sırrı"], [/incoming webhook URL|webhook URL/i, "webhook adresi"],
];
function named(about: string): string {
  if (lang() !== "tr") return about;
  for (const [re, tr] of WORDS_TR) if (re.test(about)) return about.replace(re, tr);
  return about;
}
const preview = (value: string): string => (value.length > 20 ? `${value.slice(0, 4).replace(/\s/g, " ")}••••••` : "••••••");

export function renderLeaks(): void {
  $("leak-out").replaceChildren(...leaks.slice(0, 200).map((l) => {
    const item = document.createElement("li"), title = document.createElement("b"), where = Object.assign(document.createElement("p"), { className: "hint" });
    title.textContent = named(l.about);
    const value = Object.assign(document.createElement("code"), { textContent: preview(text.slice(l.start, l.end)), translate: false });
    where.append(t("leakLine", { n: l.line }), " · ", value, ...(l.sure ? [` · ${t("leakSure", { p: Math.round(l.sure * 100) })}`] : []));
    item.append(title, where);
    return item;
  }));
  $("leak-save").hidden = !leaks.length;
  if (!text) $("leak-status").textContent = "";
  else setStatus("leak-status", leaks.length ? t("leakFound", { n: leaks.length }) : t("leakNone"), !leaks.length);
}
async function scan(): Promise<void> {
  const mine = ++run, input = field.value;
  leaks = [];
  text = safe = "";
  if (!input.trim()) { renderLeaks(); return; }
  try {
    if (input.length > MAX) throw new Error("the text is too long");
    // the rules and the classifier are 280 KB, so they load on first use
    const { findLeaks, redact } = await import("./leak.ts");
    const found = await findLeaks(input, name, async (done) => {
      if (mine === run) setStatus("leak-status", `${t("working")} ${Math.round(done * 100)}%`, true);
      await new Promise((ok) => setTimeout(ok, 0));
    });
    if (mine !== run) return;
    leaks = found;
    text = input;
    safe = redact(text, leaks, t("leakLabel"));
    renderLeaks();
  } catch (e) {
    if (mine === run) { renderLeaks(); setStatus("leak-status", errText(e), false); }
  }
}
field.addEventListener("input", (e) => {
  if (e.isTrusted) name = ""; // typed or pasted, no longer the file
  clearTimeout(timer);
  timer = setTimeout(() => { void scan(); }, 250);
});
const pick = $<HTMLInputElement>("leak-file");
pick.addEventListener("change", async () => {
  const file = pick.files?.[0];
  if (!file) return;
  try {
    if (file.size > MAX) throw new Error("the text is too long");
    const content = new TextDecoder().decode(await file.arrayBuffer());
    if (content.includes("\0")) throw new Error("the file is not plain text");
    name = file.name;
    field.value = content;
    await scan();
  } catch (e) { run++; leaks = []; text = ""; renderLeaks(); setStatus("leak-status", errText(e), false); }
});
$("leak-copy").addEventListener("click", (e) => { void copy(safe, e.currentTarget as HTMLElement); });
$("leak-download").addEventListener("click", () => download(new Blob([safe], { type: "text/plain" }), name ? name.replace(/(\.[^.]*)?$/, `-${t("leakFile")}$1`) : `${t("leakFile")}.txt`));
