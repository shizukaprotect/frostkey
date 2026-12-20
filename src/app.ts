import {
  analyzePassword, generatePassword, digest, HASHES, encryptText, decryptText, decodeJwt,
  encryptFile, decryptFile, isEncryptedFile, safeFileName, FILE_EXTENSION, MAX_FILE_BYTES,
  pwnedCount, crackTime,
  type CharsetName,
} from "./core.ts";
import { generatePassphrase, parseWordlist, MIN_WORDS_IN_LIST } from "./passphrase.ts";

/** Typed getElementById: fails loudly if the markup and the script drift apart. */
function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element #${id}`);
  return el as T;
}
const li = (text: string): HTMLLIElement => Object.assign(document.createElement("li"), { textContent: text });

// ---------- tabs ----------
const tabs = document.querySelectorAll<HTMLButtonElement>(".tabs button");
function show(name: string): void {
  tabs.forEach((b) => b.setAttribute("aria-selected", String(b.dataset["tab"] === name)));
  document.querySelectorAll<HTMLElement>(".panel").forEach((p) => { p.hidden = p.id !== name; });
  history.replaceState(null, "", `#${name}`);
}
tabs.forEach((b) => b.addEventListener("click", () => show(b.dataset["tab"] ?? "strength")));
const initial = location.hash.slice(1);
if (initial && document.querySelector(`.panel#${CSS.escape(initial)}`)) show(initial);

async function copy(text: string, button?: HTMLElement): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    if (button) {
      const t = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = t; }, 1200);
    }
  } catch { /* clipboard blocked: the text is still selectable */ }
}

// ---------- strength ----------
const COLORS = ["var(--red)", "var(--red)", "var(--amber)", "var(--teal)", "var(--ice)"] as const;
const pw = $<HTMLInputElement>("pw");
function renderStrength(): void {
  const value = pw.value;
  const r = analyzePassword(value);
  const bar = $("meter-bar");
  bar.style.width = value ? `${Math.max(6, Math.min(100, r.entropy / 1.2))}%` : "0";
  bar.style.background = COLORS[r.score];
  $("pw-label").textContent = value ? r.label : "–";
  $("pw-entropy").textContent = value ? `${r.entropy} bits` : "–";
  $("pw-time").textContent = value ? r.crackTime : "–";
  $("pw-notes").replaceChildren(...r.notes.map(li));
}
pw.addEventListener("input", renderStrength);
$("pw-toggle").addEventListener("click", () => {
  const hidden = pw.type === "password";
  pw.type = hidden ? "text" : "password";
  $("pw-toggle").textContent = hidden ? "Hide" : "Show";
});

// ---------- generator ----------
const genLen = $<HTMLInputElement>("gen-len");
function generate(): void {
  const sets = [...document.querySelectorAll<HTMLInputElement>(".checks input:checked")].map((c) => c.value as CharsetName);
  try { $("gen-out").textContent = generatePassword(Number(genLen.value), sets); }
  catch (e) { $("gen-out").textContent = (e as Error).message; }
}
genLen.addEventListener("input", () => { $("gen-len-v").textContent = genLen.value; generate(); });
document.querySelectorAll<HTMLInputElement>(".checks input").forEach((c) => c.addEventListener("change", generate));
$("gen-btn").addEventListener("click", generate);
$("gen-copy").addEventListener("click", (e) => copy($("gen-out").textContent ?? "", e.currentTarget as HTMLElement));
generate();

// ---------- hash ----------
let hashRun = 0;
async function renderHashes(data: string | Uint8Array<ArrayBuffer>): Promise<void> {
  const run = ++hashRun;
  const rows = await Promise.all(HASHES.map(async (h) => [h, await digest(h, data)] as const));
  if (run !== hashRun) return; // a newer input arrived meanwhile
  $("hash-out").replaceChildren(...rows.map(([h, v]) => {
    const tr = document.createElement("tr");
    const a = document.createElement("td"); a.textContent = h;
    const b = document.createElement("td"); b.textContent = v; b.title = "Click to copy";
    b.addEventListener("click", () => copy(v));
    tr.append(a, b);
    return tr;
  }));
}
const hashIn = $<HTMLTextAreaElement>("hash-in");
const hashFile = $<HTMLInputElement>("hash-file");
hashIn.addEventListener("input", () => renderHashes(hashIn.value));
hashFile.addEventListener("change", async () => {
  const f = hashFile.files?.[0];
  if (f) renderHashes(new Uint8Array(await f.arrayBuffer()));
});
renderHashes("");

// ---------- encrypt ----------
const encIn = $<HTMLTextAreaElement>("enc-in");
const encPw = $<HTMLInputElement>("enc-pw");
const encOut = $<HTMLTextAreaElement>("enc-out");
function status(msg: string, ok: boolean): void {
  const s = $("enc-status");
  s.textContent = msg;
  s.className = `status ${ok ? "ok" : "err"}`;
}
async function runCipher(mode: "enc" | "dec"): Promise<void> {
  if (!encPw.value) return status("Enter a password first.", false);
  status(mode === "enc" ? "Deriving key and encrypting…" : "Deriving key and decrypting…", true);
  try {
    encOut.value = mode === "enc" ? await encryptText(encIn.value, encPw.value) : await decryptText(encIn.value, encPw.value);
    status(mode === "enc" ? "Encrypted. Share the payload; send the password another way." : "Decrypted and authenticated.", true);
  } catch (e) {
    encOut.value = "";
    status((e as Error).message, false);
  }
}
$("enc-btn").addEventListener("click", () => runCipher("enc"));
$("dec-btn").addEventListener("click", () => runCipher("dec"));

// ---------- JWT ----------
const jwtIn = $<HTMLTextAreaElement>("jwt-in");
jwtIn.addEventListener("input", () => {
  const t = jwtIn.value.trim();
  $("jwt-h").textContent = "";
  $("jwt-p").textContent = "";
  if (!t) { $("jwt-warn").replaceChildren(); return; }
  try {
    const r = decodeJwt(t);
    $("jwt-h").textContent = JSON.stringify(r.header, null, 2);
    $("jwt-p").textContent = JSON.stringify(r.payload, null, 2);
    $("jwt-warn").replaceChildren(...r.warnings.map(li));
  } catch (e) {
    $("jwt-warn").replaceChildren(li((e as Error).message));
  }
});

// ---------- file encryption ----------
const fileIn = $<HTMLInputElement>("file-in");
const filePw = $<HTMLInputElement>("file-pw");
const fileBtn = $<HTMLButtonElement>("file-btn");
const fileDrop = $("file-drop");
let picked: { file: File; encrypted: boolean } | null = null;

function fileStatus(msg: string, ok: boolean): void {
  const s = $("file-status");
  s.textContent = msg;
  s.className = `status ${ok ? "ok" : "err"}`;
}
function humanSize(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}
async function pickFile(file: File | undefined): Promise<void> {
  picked = null;
  fileBtn.disabled = true;
  if (!file) return;
  if (file.size > MAX_FILE_BYTES + 1024) return fileStatus("Files up to 256 MB are supported.", false);
  const head = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  picked = { file, encrypted: isEncryptedFile(head) };
  $("file-label").textContent = `${file.name} · ${humanSize(file.size)}`;
  fileBtn.textContent = picked.encrypted ? "Decrypt & download" : "Encrypt & download";
  fileBtn.disabled = false;
  fileStatus(picked.encrypted ? "FrostKey file detected: enter its password to decrypt it." : "Ready to encrypt.", true);
}
function download(data: Uint8Array<ArrayBuffer>, name: string): void {
  const url = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
fileIn.addEventListener("change", () => pickFile(fileIn.files?.[0]));
fileDrop.addEventListener("dragover", () => fileDrop.classList.add("over"));
["dragleave", "drop"].forEach((ev) => fileDrop.addEventListener(ev, () => fileDrop.classList.remove("over")));
fileBtn.addEventListener("click", async () => {
  if (!picked) return;
  if (!filePw.value) return fileStatus("Enter a password first.", false);
  const { file, encrypted } = picked;
  fileBtn.disabled = true;
  fileStatus(encrypted ? "Deriving key and decrypting…" : "Deriving key and encrypting…", true);
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (encrypted) {
      const { name, data } = await decryptFile(bytes, filePw.value);
      download(data, name);
      fileStatus(`Decrypted and verified: ${name} (${humanSize(data.length)}).`, true);
    } else {
      const out = await encryptFile(bytes, file.name, filePw.value);
      const name = `${safeFileName(file.name)}${FILE_EXTENSION}`;
      download(out, name);
      fileStatus(`Encrypted: ${name} (${humanSize(out.length)}). Keep the password safe; it cannot be recovered.`, true);
    }
  } catch (e) {
    fileStatus((e as Error).message, false);
  } finally {
    fileBtn.disabled = false;
  }
});

// ---------- breach check ----------
const pwnedBtn = $<HTMLButtonElement>("pwned-btn");
const pwnedOut = $("pwned-out");
pw.addEventListener("input", () => { pwnedOut.textContent = ""; });
pwnedBtn.addEventListener("click", async () => {
  if (!pw.value) { pwnedOut.textContent = "Type a password first."; pwnedOut.className = "status err"; return; }
  pwnedBtn.disabled = true;
  pwnedOut.textContent = "Checking…";
  pwnedOut.className = "status";
  try {
    const n = await pwnedCount(pw.value);
    pwnedOut.textContent = n
      ? `Found in ${n.toLocaleString("en-US")} breaches. Do not use this password.`
      : "Not found in known breaches. That alone does not make it strong.";
    pwnedOut.className = `status ${n ? "err" : "ok"}`;
  } catch (e) {
    pwnedOut.textContent = navigator.onLine ? `Check failed: ${(e as Error).message}` : "You are offline; the breach check needs a connection.";
    pwnedOut.className = "status err";
  } finally {
    pwnedBtn.disabled = false;
  }
});

// ---------- passphrase ----------
const ppLang = $<HTMLSelectElement>("pp-lang");
const ppSep = $<HTMLSelectElement>("pp-sep");
const ppCount = $<HTMLInputElement>("pp-count");
const ppCap = $<HTMLInputElement>("pp-cap");
const ppNum = $<HTMLInputElement>("pp-num");
const ppWords = $<HTMLTextAreaElement>("pp-words");
const ppFile = $<HTMLInputElement>("pp-file");
const lists: Partial<Record<"en" | "tr", readonly string[]>> = {};
let customWords: readonly string[] = [];

async function builtinList(lang: "en" | "tr"): Promise<readonly string[]> {
  // loaded on first use so the other tabs do not pay for ~12 KB of words
  lists[lang] ??= lang === "tr" ? (await import("./wordlists/tr.ts")).default : (await import("./wordlists/en.ts")).default;
  return lists[lang]!;
}
function ppError(msg: string): void {
  $("pp-out").textContent = msg;
  ["pp-entropy", "pp-time"].forEach((id) => { $(id).textContent = "–"; });
}
async function makePassphrase(): Promise<void> {
  const lang = ppLang.value;
  $("pp-custom").hidden = lang !== "custom";
  const words = lang === "custom" ? customWords : await builtinList(lang === "tr" ? "tr" : "en");
  $("pp-list").textContent = words.length ? `${words.length.toLocaleString("en-US")} words` : "empty";
  try {
    const r = generatePassphrase({
      words, count: Number(ppCount.value), separator: ppSep.value,
      capitalize: ppCap.checked, addNumber: ppNum.checked, locale: lang === "tr" ? "tr" : "en",
    });
    $("pp-out").textContent = r.phrase;
    $("pp-entropy").textContent = `${r.entropy} bits`;
    $("pp-time").textContent = crackTime(r.entropy);
  } catch (e) {
    ppError(lang === "custom" && !words.length ? "Add your words below." : (e as Error).message);
  }
}
function loadCustom(text: string): void {
  const s = $("pp-custom-status");
  try {
    const r = parseWordlist(text);
    customWords = r.words;
    const bits = r.words.length > 1 ? Math.log2(r.words.length).toFixed(2) : "0";
    const extra = [r.duplicates && `${r.duplicates} duplicates removed`, r.skipped && `${r.skipped} entries skipped`].filter(Boolean).join(", ");
    s.textContent = `${r.words.length.toLocaleString("en-US")} different words (${bits} bits per word)${extra ? `; ${extra}` : ""}.`;
    s.className = `status ${r.words.length >= MIN_WORDS_IN_LIST ? "ok" : "err"}`;
    if (r.words.length && r.words.length < MIN_WORDS_IN_LIST) s.textContent += ` Add at least ${MIN_WORDS_IN_LIST - r.words.length} more.`;
  } catch (e) {
    customWords = [];
    s.textContent = (e as Error).message;
    s.className = "status err";
  }
  makePassphrase();
}
[ppLang, ppSep, ppCap, ppNum].forEach((el) => el.addEventListener("change", makePassphrase));
ppCount.addEventListener("input", () => { $("pp-count-v").textContent = ppCount.value; makePassphrase(); });
$("pp-btn").addEventListener("click", makePassphrase);
$("pp-copy").addEventListener("click", (e) => copy($("pp-out").textContent ?? "", e.currentTarget as HTMLElement));
let typing: ReturnType<typeof setTimeout> | undefined;
ppWords.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => loadCustom(ppWords.value), 250); });
ppFile.addEventListener("change", async () => {
  const f = ppFile.files?.[0];
  if (!f) return;
  if (f.size > 5 * 1024 * 1024) { ppError("Word list files are limited to 5 MB."); return; }
  ppWords.value = await f.text();
  loadCustom(ppWords.value);
});
makePassphrase();

// ---------- installable, offline app ----------
if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost")) {
  navigator.serviceWorker.register("./sw.js").catch(() => { /* the app still works online */ });
}
interface InstallPromptEvent extends Event { prompt(): Promise<void> }
let installEvent: InstallPromptEvent | null = null;
const installBtn = $<HTMLButtonElement>("install-btn");
addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  installEvent = e as InstallPromptEvent;
  installBtn.hidden = false;
});
installBtn.addEventListener("click", async () => {
  installBtn.hidden = true;
  await installEvent?.prompt();
  installEvent = null;
});
addEventListener("appinstalled", () => { installBtn.hidden = true; });
