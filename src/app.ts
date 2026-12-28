import {
  analyzePassword, generatePassword, digest, HASHES, encryptText, decryptText, decodeJwt, verifyJwt,
  safeFileName, FILE_EXTENSION,
  pwnedCount, crackTimeParts, personalDictionary, type Dictionary,
  type CharsetName,
} from "./core.ts";
import { generatePassphrase, parseWordlist, MIN_WORDS_IN_LIST } from "./passphrase.ts";
import { encryptStream, openEncrypted, blobSource, fileFormat, MAX_STREAM_BYTES } from "./files.ts";
import { encryptAge, openAge, isAge, ageLockedWith, AGE_EXTENSION, type AgeLock, type AgeSecret } from "./age.ts";
import { keyFile, newAgeKey, parseIdentities, parseRecipients } from "./age-keys.ts";
import { combineParts, splitSecret, MAX_SECRET } from "./shares.ts";
import { inspectKeys, MAX_KEYS, type KeyResult } from "./keys.ts";
import type { Outcome, SelfCheck } from "./selftest.ts";
import { useArgon2, useScrypt, useCostGuard, describeKdf } from "./kdf.ts";
import { scriptURL } from "./trusted.ts";
import { t, fmt, translateError, setLang, detectLang, lang, numberLocale, type Lang } from "./i18n.ts";

const errText = (e: unknown): string => translateError((e as Error).message);
function crackText(entropy: number): string {
  const { value, unit } = crackTimeParts(entropy);
  if (unit === "instant" || unit === "centuries") return t(`unit.${unit}`);
  return t(`unit.${unit}`, { n: value.toLocaleString(numberLocale(), { maximumFractionDigits: 1 }) });
}
const bits = (n: number): string => t("bits", { n: n.toLocaleString(numberLocale()) });

/** Typed getElementById: fails loudly if the markup and the script drift apart. */
function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element #${id}`);
  return el as T;
}
const li = (text: string): HTMLLIElement => Object.assign(document.createElement("li"), { textContent: text });

// ---------- assistive technology ----------
/**
 * Says something once through a hidden status line, for changes that are visible but have no status
 * line of their own. A newer message replaces a waiting one, so typing gives one message at the end.
 */
let announceTimer: ReturnType<typeof setTimeout> | undefined;
function announce(text: () => string, delay = 1000): void {
  clearTimeout(announceTimer);
  $("announce").textContent = ""; // the same message twice must still be a change
  announceTimer = setTimeout(() => { $("announce").textContent = text(); }, delay);
}
/** Marks a field as the cause of the error in a status line, or removes the mark. */
function fieldError(id: string, statusId: string | null): void {
  const field = $(id);
  if (statusId) {
    field.setAttribute("aria-invalid", "true");
    field.setAttribute("aria-describedby", statusId);
  } else {
    field.removeAttribute("aria-invalid");
    field.removeAttribute("aria-describedby");
  }
}
/** A button that is working. Not `disabled`: that would drop the keyboard focus back to the page. */
function setBusy(button: HTMLElement, busy: boolean): void {
  if (busy) button.setAttribute("aria-disabled", "true");
  else button.removeAttribute("aria-disabled");
}
const isBusy = (button: HTMLElement): boolean => button.getAttribute("aria-disabled") === "true";

// ---------- language ----------
setLang(detectLang());

// ---------- heavy key derivation ----------
// A file or payload picks its own KDF settings; ask before running ones far above FrostKey's own.
useCostGuard((k) => window.confirm(t("heavyKdf", {
  desc: k.id === "scrypt" ? `scrypt, ${Math.round(2 ** k.logN / 1024)} MiB` : describeKdf(k),
})));

// ---------- Argon2id in a Web Worker ----------
// Falls back to the main thread (the default in kdf.ts) if workers are unavailable.
try {
  const worker = new Worker(scriptURL(new URL("./kdf-worker.js", import.meta.url)), { type: "module" });
  let nextId = 0;
  const waiting = new Map<number, { ok: (k: Uint8Array) => void; fail: (e: Error) => void }>();
  worker.onmessage = (e: MessageEvent<{ id: number; key?: Uint8Array; error?: string }>) => {
    const w = waiting.get(e.data.id);
    if (!w) return;
    waiting.delete(e.data.id);
    if (e.data.key) w.ok(e.data.key);
    else w.fail(new Error(e.data.error ?? "key derivation failed"));
  };
  worker.onerror = () => {
    for (const w of waiting.values()) w.fail(new Error("key derivation failed"));
    waiting.clear();
  };
  useArgon2((password, salt, params) => new Promise((ok, fail) => {
    const id = nextId++;
    waiting.set(id, { ok, fail });
    worker.postMessage({ id, password: password.slice(), salt: salt.slice(), m: params.m, t: params.t, p: params.p });
  }));
  useScrypt((password, salt, logN) => new Promise((ok, fail) => {
    const id = nextId++;
    waiting.set(id, { ok, fail });
    worker.postMessage({ id, kind: "scrypt", password: password.slice(), salt: salt.slice(), logN });
  }));
} catch { /* keep the main-thread implementation */ }

// ---------- forget secrets in the background ----------
// JavaScript cannot wipe strings from memory, but it can drop the page's references to them: after
// a while in the background, password and key fields are emptied (and the strength readout reset).
const IDLE_MINUTES = 5;
let idleTimer: ReturnType<typeof setTimeout> | undefined;
document.addEventListener("visibilitychange", () => {
  clearTimeout(idleTimer);
  if (document.visibilityState !== "hidden") return;
  idleTimer = setTimeout(() => {
    let cleared = false;
    for (const el of document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("input[type=password], #file-key, #jwt-key, #key-in, #split-in, #join-in, #pw-personal")) {
      if (el.value) { el.value = ""; el.dispatchEvent(new Event("input")); cleared = true; }
    }
    if (cleared) $("enc-status").textContent = t("pwCleared", { min: IDLE_MINUTES });
  }, IDLE_MINUTES * 60_000);
});

// ---------- tabs ----------
const tabs = document.querySelectorAll<HTMLButtonElement>(".tabs button");
function show(name: string): void {
  tabs.forEach((b) => {
    const on = b.dataset["tab"] === name;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1; // roving tabindex: Tab enters the tab list once, arrows move inside it
    if (on) b.scrollIntoView({ block: "nearest", inline: "nearest" }); // the list scrolls on phones
  });
  document.querySelectorAll<HTMLElement>(".panel").forEach((p) => { p.hidden = p.id !== name; });
  history.replaceState(null, "", `#${name}`);
}
tabs.forEach((b) => b.addEventListener("click", () => show(b.dataset["tab"] ?? "strength")));
// WAI-ARIA tabs pattern, automatic activation: arrows, Home and End move between tabs
document.querySelector(".tabs")?.addEventListener("keydown", (ev) => {
  const e = ev as KeyboardEvent;
  if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return; // Alt+Left is the browser's Back
  const list = [...tabs];
  const i = list.indexOf(document.activeElement as HTMLButtonElement);
  if (i < 0) return;
  const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: list.length - 1 }[e.key];
  if (next === undefined) return;
  e.preventDefault();
  const tab = list[(next + list.length) % list.length]!;
  show(tab.dataset["tab"] ?? "strength");
  tab.focus();
});
const initial = location.hash.slice(1);
if (initial && document.querySelector(`.panel#${CSS.escape(initial)}`)) show(initial);

// Secrets (generated passwords and passphrases) are wiped from the clipboard after a while, so
// they do not linger there or in a clipboard history. The clipboard is only read back where the
// browser already allows it without asking; otherwise it is cleared as long as FrostKey was the
// last to copy. Browsers refuse clipboard writes from a page without focus, so a clear that comes
// due in the background waits for the page to get focus back.
const CLIP_CLEAR_S = 45;
let clipSecret: string | null = null;
let clipTimer: ReturnType<typeof setTimeout> | undefined;
async function clearClipboard(): Promise<void> {
  const secret = clipSecret;
  if (!secret) return;
  if (!document.hasFocus()) { window.addEventListener("focus", () => { void clearClipboard(); }, { once: true }); return; }
  try {
    const perm = await navigator.permissions?.query({ name: "clipboard-read" as PermissionName }).catch(() => null);
    if (perm?.state === "granted" && (await navigator.clipboard.readText()) !== secret) { clipSecret = null; return; }
    await navigator.clipboard.writeText("");
    clipSecret = null;
  } catch { /* clipboard blocked: nothing to clear we can reach */ }
}

/** What a copy button says for the moment, and the label it goes back to. */
const copySaid = new WeakMap<HTMLElement, { said: string; label: string; timer: ReturnType<typeof setTimeout> }>();
async function copy(text: string, button?: HTMLElement, secret = false): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    clearTimeout(clipTimer);
    clipSecret = secret && text ? text : null;
    if (clipSecret) clipTimer = setTimeout(() => { void clearClipboard(); }, CLIP_CLEAR_S * 1000);
    const said = secret ? t("clipCleared", { s: CLIP_CLEAR_S }) : t("copied");
    announce(() => said, 100);
    if (button) {
      const last = copySaid.get(button);
      clearTimeout(last?.timer);
      // pressed again before the label was back
      const label = last && button.textContent === last.said ? last.label : button.textContent;
      button.textContent = said;
      const ownName = button.closest(".hashes") !== null;
      if (!ownName) button.setAttribute("aria-label", label); // the status line says it; a new name would say it twice
      const timer = setTimeout(() => {
        if (button.textContent === said) button.textContent = label; // else the language changed meanwhile
        if (!ownName) button.removeAttribute("aria-label");
      }, secret ? 3000 : 1200);
      copySaid.set(button, { said, label, timer });
    }
  } catch { /* clipboard blocked: the text is still selectable */ }
}

// ---------- strength ----------
const COLORS = ["var(--red)", "var(--red)", "var(--amber)", "var(--teal)", "var(--ice)"] as const;
const pw = $<HTMLInputElement>("pw");
// The word lists make the estimate smarter (dictionary words); they load on first use.
let strengthDicts: Dictionary[] = [];
let dictsRequested = false;
function loadStrengthDicts(): void {
  if (dictsRequested) return;
  dictsRequested = true;
  Promise.all([import("./wordlists/en.ts"), import("./wordlists/tr.ts")]).then(([en, tr]) => {
    strengthDicts = [{ name: "en", words: new Set(en.default) }, { name: "tr", words: new Set(tr.default) }];
    renderStrength();
  }).catch(() => { /* the estimate still works without them */ });
}
function renderStrength(): void {
  const value = pw.value;
  if (value) loadStrengthDicts();
  const personal = $<HTMLInputElement>("pw-personal").value.trim();
  const r = analyzePassword(value, personal ? [personalDictionary(personal), ...strengthDicts] : strengthDicts);
  const bar = $("meter-bar");
  bar.style.width = value ? `${Math.max(6, Math.min(100, r.entropy / 1.2))}%` : "0";
  bar.style.background = COLORS[r.score];
  $("pw-label").textContent = value ? t(`label.${r.score}`) : "–";
  $("pw-entropy").textContent = value ? bits(r.entropy) : "–";
  $("pw-time").textContent = value ? crackText(r.entropy) : "–";
  $("pw-notes").replaceChildren(...r.codes.map((c) => li(t(`note.${c}`))));
}
for (const field of [pw, $("pw-personal")]) {
  field.addEventListener("input", () => {
    renderStrength();
    announce(() => (pw.value ? t("strengthSaid", { label: $("pw-label").textContent, time: $("pw-time").textContent }) : ""));
  });
}
$("pw-toggle").addEventListener("click", () => {
  const hidden = pw.type === "password";
  pw.type = hidden ? "text" : "password";
  $("pw-toggle").textContent = hidden ? t("hide") : t("show");
});

// ---------- generator ----------
const genLen = $<HTMLInputElement>("gen-len");
function generate(): void {
  const sets = [...document.querySelectorAll<HTMLInputElement>(".checks input:checked")].map((c) => c.value as CharsetName);
  try { $("gen-out").textContent = generatePassword(Number(genLen.value), sets); }
  catch (e) { $("gen-out").textContent = errText(e); }
}
genLen.addEventListener("input", () => { $("gen-len-v").textContent = genLen.value; generate(); });
document.querySelectorAll<HTMLInputElement>(".checks input").forEach((c) => c.addEventListener("change", generate));
$("gen-btn").addEventListener("click", generate);
$("gen-copy").addEventListener("click", (e) => copy($("gen-out").textContent ?? "", e.currentTarget as HTMLElement, true));
generate();

// ---------- hash ----------
/** A row of a table of hashes or fingerprints: a click on the value or its button copies it. */
function copyRow(label: string, value: string): HTMLTableRowElement {
  const row = document.createElement("tr");
  const head = Object.assign(document.createElement("th"), { scope: "row", textContent: label });
  const text = Object.assign(document.createElement("span"), { textContent: value, title: t("clickToCopy") });
  const button = Object.assign(document.createElement("button"), { type: "button", className: "ghost", textContent: t("copy") });
  button.setAttribute("aria-label", t("copyNamed", { name: label }));
  for (const el of [text, button]) el.addEventListener("click", () => copy(value, button));
  const cell = document.createElement("td");
  cell.append(text, button);
  row.append(head, cell);
  return row;
}
let hashRun = 0;
async function renderHashes(data: string | Uint8Array<ArrayBuffer>): Promise<void> {
  const run = ++hashRun;
  const rows = await Promise.all(HASHES.map(async (h) => [h, await digest(h, data)] as const));
  if (run !== hashRun) return; // a newer input arrived meanwhile
  $("hash-out").replaceChildren(...rows.map(([h, v]) => copyRow(h, v)));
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
const clearEncErrors = (): void => ["enc-in", "enc-pw"].forEach((id) => fieldError(id, null));
for (const el of [encIn, encPw]) el.addEventListener("input", clearEncErrors);
async function runCipher(mode: "enc" | "dec"): Promise<void> {
  clearEncErrors();
  if (!encPw.value) {
    fieldError("enc-pw", "enc-status");
    return status(t("needPassword"), false);
  }
  status(mode === "enc" ? t("deriveEnc") : t("deriveDec"), true);
  try {
    encOut.value = mode === "enc" ? await encryptText(encIn.value, encPw.value) : await decryptText(encIn.value, encPw.value);
    status(mode === "enc" ? t("encDone") : t("decDone"), true);
  } catch (e) {
    encOut.value = "";
    status(errText(e), false);
    const { message } = e as Error;
    if (/^wrong password/.test(message)) fieldError("enc-pw", "enc-status");
    else if (/payload|settings$/.test(message)) fieldError("enc-in", "enc-status");
  }
}
$("enc-btn").addEventListener("click", () => runCipher("enc"));
$("dec-btn").addEventListener("click", () => runCipher("dec"));

// ---------- JWT ----------
const jwtIn = $<HTMLTextAreaElement>("jwt-in");
const jwtKey = $<HTMLTextAreaElement>("jwt-key");
function jwtStatus(msg: string, cls: "" | "ok" | "err"): void {
  const s = $("jwt-status");
  s.textContent = msg;
  s.className = `status ${cls}`;
}
const clearJwtErrors = (): void => ["jwt-in", "jwt-key", "jwt-iss", "jwt-aud"].forEach((id) => fieldError(id, null));
/** Errors about the token itself; every other one is about the key. */
const TOKEN_ERROR = /^(a JWT has|the token (?!has no kid)|unsupported algorithm|\S+ is not valid base64url JSON)/;
let jwtRun = 0;
$("jwt-verify").addEventListener("click", async () => {
  const run = ++jwtRun;
  clearJwtErrors();
  try {
    const r = await verifyJwt(jwtIn.value, jwtKey.value, { iss: $<HTMLInputElement>("jwt-iss").value, aud: $<HTMLInputElement>("jwt-aud").value });
    if (run !== jwtRun) return;
    if (!r.valid) jwtStatus(t("jwtInvalid", { alg: r.alg }), "err");
    else if (r.mismatches.length) {
      jwtStatus(`${t("jwtValidBut", { alg: r.alg })} ${r.mismatches.map((m) => t("jwtMismatch", { claim: m.claim, expected: m.expected, actual: m.actual })).join(" ")}`, "err");
      for (const m of r.mismatches) fieldError(`jwt-${m.claim}`, "jwt-status");
    } else {
      const weak = r.weaknesses.map((w) => t(`jwtWeak.${w}`, { alg: r.alg }));
      jwtStatus([t("jwtValid", { alg: r.alg }), ...weak].join(" "), weak.length ? "err" : "ok");
    }
  } catch (e) {
    if (run !== jwtRun) return;
    jwtStatus(errText(e), "err");
    fieldError(TOKEN_ERROR.test((e as Error).message) ? "jwt-in" : "jwt-key", "jwt-status");
  }
});
// a verdict belongs to one token and one key; clear it when either changes
for (const id of ["jwt-key", "jwt-iss", "jwt-aud"]) $(id).addEventListener("input", () => { jwtRun++; jwtStatus("", ""); clearJwtErrors(); });
function renderJwt(): void {
  jwtRun++;
  jwtStatus("", "");
  clearJwtErrors();
  const token = jwtIn.value.trim();
  $("jwt-h").textContent = "";
  $("jwt-p").textContent = "";
  if (!token) { $("jwt-warn").replaceChildren(); return; }
  try {
    const r = decodeJwt(token);
    $("jwt-h").textContent = JSON.stringify(r.header, null, 2);
    $("jwt-p").textContent = JSON.stringify(r.payload, null, 2);
    $("jwt-warn").replaceChildren(...r.issues.map((i) => li(i.code === "hmac" ? t("jwt.hmac", { alg: i.alg }) : t(`jwt.${i.code}`))));
  } catch (e) {
    $("jwt-warn").replaceChildren(li(errText(e)));
    fieldError("jwt-in", "jwt-warn");
  }
}
jwtIn.addEventListener("input", () => {
  renderJwt();
  announce(() => [...$("jwt-warn").children].map((x) => x.textContent).join(" "));
});

// ---------- file encryption ----------
// Files are read and encrypted in 1 MiB chunks (FKF2). Large outputs stream to disk where the
// browser allows it; otherwise they are assembled as a Blob in batches, so they never sit in
// memory as one buffer. Either way nothing is saved until every chunk has been authenticated.
const fileIn = $<HTMLInputElement>("file-in");
const filePw = $<HTMLInputElement>("file-pw");
const fileBtn = $<HTMLButtonElement>("file-btn");
const fileDrop = $("file-drop");
/** `keys`: an age file that opens with a private key instead of a password. */
let picked: { file: File; encrypted: false | "fkey" | "age"; keys: boolean } | null = null;
const fileFormatSel = $<HTMLSelectElement>("file-format");
const fileLock = $<HTMLSelectElement>("file-lock");
const fileKey = $<HTMLTextAreaElement>("file-key");

/** Whether the picked file, or the next one to encrypt, uses keys instead of a password. */
const usesKeys = (): boolean => picked?.encrypted ? picked.keys : fileFormatSel.value === "age" && fileLock.value === "keys";
let keyFieldFor: "recipients" | "identity" = "recipients";
function showLock(): void {
  const encrypted = Boolean(picked?.encrypted);
  $("file-lock-field").hidden = encrypted || fileFormatSel.value !== "age";
  $("file-keys").hidden = !usesKeys();
  filePw.hidden = usesKeys();
  $("file-new-key-field").hidden = encrypted;
  const wanted = encrypted ? "identity" : "recipients";
  if (wanted !== keyFieldFor) fileKey.value = ""; // a private key must not end up among the public ones
  keyFieldFor = wanted;
  $("file-key-label").textContent = t(encrypted ? "ageIdentity" : "ageRecipients");
  fileKey.placeholder = encrypted ? "AGE-SECRET-KEY-1…" : "age1…";
}
fileFormatSel.addEventListener("change", showLock);
fileLock.addEventListener("change", showLock);

function fileStatus(msg: string, ok: boolean): void {
  const s = $("file-status");
  s.textContent = msg;
  s.className = `status ${ok ? "ok" : "err"}`;
}
function humanSize(n: number): string {
  const f = (v: number): string => v.toLocaleString(numberLocale(), { maximumFractionDigits: 1 });
  return n < 1024 ? `${n} B` : n < 1048576 ? `${f(n / 1024)} KB` : n < 1073741824 ? `${f(n / 1048576)} MB` : `${f(n / 1073741824)} GB`;
}
const clearFileErrors = (): void => ["file-in", "file-pw", "file-key"].forEach((id) => fieldError(id, null));
filePw.addEventListener("input", clearFileErrors);
fileKey.addEventListener("input", clearFileErrors);
showLock();
$("file-new-key").addEventListener("click", async () => {
  clearFileErrors();
  try {
    const pair = await newAgeKey($<HTMLInputElement>("file-new-key-pq").checked);
    const start = pair.recipient.lastIndexOf("1") + 1;
    const name = `age-key-${pair.recipient.slice(start, start + 8)}.txt`;
    download(new Blob([keyFile(pair)], { type: "text/plain" }), name);
    fileKey.value = `${fileKey.value.trim()}\n${pair.recipient}\n`.trimStart();
    fileStatus(t("keySaved", { name }), true);
  } catch (e) {
    fileStatus(errText(e), false);
  }
});
async function pickFile(file: File | undefined): Promise<void> {
  clearFileErrors();
  picked = null;
  fileFormatSel.disabled = false;
  showLock();
  fileBtn.disabled = true;
  if (!file) return;
  if (file.size > MAX_STREAM_BYTES + 1024 * 1024) {
    fieldError("file-in", "file-status");
    return fileStatus(t("fileTooBig"), false);
  }
  const head = new Uint8Array(await file.slice(0, 32).arrayBuffer());
  const encrypted = fileFormat(head) ? "fkey" : isAge(head) ? "age" : false;
  // a damaged header is reported when the file is opened
  const keys = encrypted === "age" && await ageLockedWith(blobSource(file)).catch(() => null) === "keys";
  picked = { file, encrypted, keys };
  showLock();
  fileFormatSel.disabled = picked.encrypted !== false; // the format of an encrypted file is detected
  $("file-label").textContent = `${file.name} · ${humanSize(file.size)}`;
  fileBtn.textContent = picked.encrypted ? t("decDownload") : t("encDownload");
  fileBtn.disabled = false;
  const ready = picked.encrypted ? t("fileDetected") : t("fileReady");
  if (file.size > MEMORY_WARNING && !savePicker() && !canStream()) fileStatus(`${ready} ${t("fileMemory")}`, true);
  else fileStatus(ready, true);
}

/** Collects pieces into a Blob, folding them in every ~64 MiB so the browser can move them out of the JS heap. */
class BlobBuilder {
  private blob = new Blob([]);
  private parts: Uint8Array<ArrayBuffer>[] = [];
  private pending = 0;
  size = 0;
  add(part: Uint8Array<ArrayBuffer>): void {
    this.parts.push(part);
    this.pending += part.length;
    this.size += part.length;
    if (this.pending > 64 * 1024 * 1024) this.flush();
  }
  private flush(): void {
    this.blob = new Blob([this.blob, ...this.parts]);
    this.parts = [];
    this.pending = 0;
  }
  done(): Blob {
    this.flush();
    return this.blob;
  }
}

function download(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
fileIn.addEventListener("change", () => pickFile(fileIn.files?.[0]));
fileDrop.addEventListener("dragover", () => fileDrop.classList.add("over"));
["dragleave", "drop"].forEach((ev) => fileDrop.addEventListener(ev, () => fileDrop.classList.remove("over")));
/** Where the output goes: straight to a file on disk where the browser allows it, otherwise a Blob. */
interface Sink {
  add(part: Uint8Array<ArrayBuffer>): Promise<void>;
  size: number;
  finish(name: string): Promise<void>;
  abort(): Promise<void>;
  /** True when bytes already reached the Downloads folder, so an abort can leave a partial file. */
  readonly partial?: boolean;
}

// Above this size, write to disk as we go if the browser can (desktop Chrome/Edge: File System
// Access API). The browser writes to a temporary file and only replaces the target on close(),
// so a wrong password, tampering or truncation never leaves a partial plaintext file behind.
const DISK_THRESHOLD = 64 * 1024 * 1024;
// Without that API the whole output must fit in memory; phones often give up well before this.
const MEMORY_WARNING = 512 * 1024 * 1024;

interface SaveHandle { createWritable(): Promise<{ write(d: Uint8Array<ArrayBuffer>): Promise<void>; close(): Promise<void>; abort(): Promise<void> }> }
type SavePicker = (o: { suggestedName: string }) => Promise<SaveHandle>;
const savePicker = (): SavePicker | undefined => (window as unknown as { showSaveFilePicker?: SavePicker }).showSaveFilePicker;

async function diskSink(suggestedName: string): Promise<Sink | null> {
  const picker = savePicker();
  if (!picker) return null;
  const handle = await picker.call(window, { suggestedName }); // AbortError if the user cancels
  const w = await handle.createWritable();
  const sink: Sink = {
    size: 0,
    async add(part) { await w.write(part); sink.size += part.length; },
    async finish() { await w.close(); },
    async abort() { await w.abort().catch(() => {}); },
  };
  return sink;
}
/**
 * Streams the output to a download served by the service worker (Firefox, Safari and any browser
 * without showSaveFilePicker). The page only sends a chunk when the download asks for one, so at
 * most a few chunks are in memory. Returns null when no service worker controls the page.
 */
// WebKit (Safari, and every browser on iOS) cancels downloads streamed from a service worker.
const webkitOnly = /AppleWebKit/.test(navigator.userAgent) && !/(Chrome|Chromium|Edg)\//.test(navigator.userAgent);
const canStream = (): boolean => !webkitOnly && !!navigator.serviceWorker?.controller;
async function streamSink(name: string): Promise<Sink | null> {
  const worker = navigator.serviceWorker?.controller;
  if (!worker || !canStream()) return null;
  const id = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const channel = new MessageChannel();
  const port = channel.port1;
  let credits = 0;
  let cancelled = false;
  let wake: (() => void) | null = null;
  const ready = new Promise<void>((ok, fail) => {
    const timer = setTimeout(() => fail(new Error("download could not start")), 3000);
    port.onmessage = (e: MessageEvent<{ type: string }>) => {
      if (e.data.type === "ready") { clearTimeout(timer); ok(); }
      else if (e.data.type === "pull") credits++;
      else if (e.data.type === "cancel") cancelled = true;
      wake?.();
      wake = null;
    };
  });
  worker.postMessage({ type: "download", id, name }, [channel.port2]);
  await ready;
  const ping = setInterval(() => worker.postMessage({ type: "ping" }), 10_000);
  // an attachment response downloads without leaving the page
  location.href = new URL(`dist/__download/${id}`, document.baseURI).href;
  const stop = (): void => { clearInterval(ping); port.close(); };
  const sink: Sink = {
    size: 0,
    async add(part) {
      while (!credits && !cancelled) await new Promise<void>((ok) => { wake = ok; });
      if (cancelled) { stop(); throw new Error("the download was cancelled"); }
      credits--;
      // send a copy: the producer may still need its buffer (FKF2 reuses the header as additional data)
      const own = part.slice();
      sink.size += own.length;
      port.postMessage({ type: "chunk", data: own.buffer }, [own.buffer]);
    },
    async finish() { port.postMessage({ type: "end" }); stop(); },
    async abort() { port.postMessage({ type: "abort" }); stop(); },
    get partial() { return sink.size > 0; },
  };
  return sink;
}
function blobSink(): Sink {
  const out = new BlobBuilder();
  return {
    get size() { return out.size; },
    async add(part) { out.add(part); },
    async finish(name) { download(new Blob([out.done()], { type: "application/octet-stream" }), name); },
    async abort() {},
  };
}

fileBtn.addEventListener("click", async () => {
  if (!picked || isBusy(fileBtn)) return;
  clearFileErrors();
  const { file, encrypted } = picked;
  let lock: AgeLock = filePw.value, secret: AgeSecret = filePw.value;
  if (usesKeys()) {
    try {
      // checked here, before a save dialog opens
      const keys = encrypted ? parseIdentities(fileKey.value) : parseRecipients(fileKey.value);
      if (keys.length === 0) throw new Error(encrypted ? "an age private key is required" : "an age public key is required");
      if (encrypted) secret = { identities: keys };
      else lock = { recipients: keys };
    } catch (e) {
      fieldError("file-key", "file-status");
      return fileStatus(errText(e), false);
    }
  } else if (!filePw.value) {
    fieldError("file-pw", "file-status");
    return fileStatus(t("needPassword"), false);
  }
  // the save dialog must open while the click still counts as a user gesture, so before any KDF work
  const useAge = encrypted ? encrypted === "age" : fileFormatSel.value === "age";
  const suggested = encrypted
    ? safeFileName(file.name.replace(/\.(fkey|age)$/i, "")) || "decrypted"
    : `${safeFileName(file.name)}${useAge ? AGE_EXTENSION : FILE_EXTENSION}`;
  let sink: Sink;
  try {
    sink = (file.size > DISK_THRESHOLD ? (await diskSink(suggested)) ?? (await streamSink(suggested)) : null) ?? blobSink();
  } catch (e) {
    return fileStatus((e as Error).name === "AbortError" ? t("fileCancelled") : errText(e), false);
  }
  setBusy(fileBtn, true);
  fileStatus(encrypted ? t("deriveDec") : t("deriveEnc"), true);
  const progress = (done: number, total: number): void => {
    // outside the status line, which would read out every percent
    $("file-progress").textContent = t(encrypted ? "decrypting" : "encrypting", { pct: total ? Math.min(100, Math.floor((done / total) * 100)) : 100 });
  };
  try {
    if (encrypted) {
      // age files carry no name, so the output is named after the input without ".age"
      const opened = useAge
        ? { ...(await openAge(blobSource(file), secret)), name: suggested }
        : await openEncrypted(blobSource(file), filePw.value);
      for await (const chunk of opened.chunks()) { await sink.add(chunk); progress(sink.size, opened.size); }
      await sink.finish(opened.name);
      fileStatus(t("fileDecDone", { name: opened.name, size: humanSize(opened.size) }), true);
    } else {
      const pieces = useAge ? encryptAge(blobSource(file), lock) : encryptStream(blobSource(file), file.name, filePw.value);
      for await (const piece of pieces) {
        await sink.add(piece);
        progress(sink.size, file.size);
      }
      await sink.finish(suggested);
      fileStatus(t("fileEncDone", { name: suggested, size: humanSize(sink.size) }), true);
    }
  } catch (e) {
    await sink.abort();
    // each chunk is authenticated before it is written, so what reached the disk is genuine, but
    // a streamed download cannot be taken back: tell the user the file there is incomplete
    fileStatus(sink.partial ? `${errText(e)} ${t("filePartial")}` : errText(e), false);
    const { message } = e as Error;
    if (/^wrong password/.test(message)) fieldError("file-pw", "file-status");
    else if (/^(none of these keys|the age key)/.test(message)) fieldError("file-key", "file-status");
    else if (encrypted && /^(file|not an?|age|this age) |settings$/.test(message)) fieldError("file-in", "file-status");
  } finally {
    $("file-progress").textContent = "";
    setBusy(fileBtn, false);
  }
});

// ---------- key check ----------
const keyIn = $<HTMLTextAreaElement>("key-in");
let keyRun = 0;
let keyResult: Awaited<ReturnType<typeof inspectKeys>> | { error: string } | null = null;

function keyCard(r: KeyResult, index: number, total: number): HTMLElement {
  const card = document.createElement("article");
  card.className = "key";
  if (total > 1 || r.kid !== undefined) {
    const title = [total > 1 ? t("keyNth", { i: index + 1 }) : "", r.kid === undefined ? "" : `kid ${r.kid}`].filter(Boolean).join(" · ");
    card.append(Object.assign(document.createElement("h3"), { textContent: title }));
  }
  const notes = Object.assign(document.createElement("ul"), { className: "notes" });
  if ("error" in r) {
    notes.append(Object.assign(li(t("keyUnread", { msg: translateError(r.error) })), { className: "bad" }));
    card.append(notes);
    return card;
  }
  const stats = Object.assign(document.createElement("dl"), { className: "stats" });
  for (const [label, value] of [[t("keyType"), r.name], [t("keySize"), bits(r.bits)], [t("keySource"), t(`keySource.${r.source}`)]] as const) {
    const box = document.createElement("div");
    box.append(Object.assign(document.createElement("dt"), { textContent: label }), Object.assign(document.createElement("dd"), { textContent: value }));
    stats.append(box);
  }
  const table = Object.assign(document.createElement("table"), { className: "hashes" });
  table.createTBody().append(copyRow(t("keyThumb"), r.thumbprint), copyRow(t("keySpki"), r.spkiSha256));
  notes.append(...r.problems.map(({ code, bad, ...params }) => Object.assign(li(t(`key.${code}`, params)), { className: bad ? "bad" : "" })));
  card.append(notes, stats, table);
  return card;
}
function renderKeys(): void {
  const status = $("key-status");
  const r = keyResult;
  fieldError("key-in", r && "error" in r ? "key-status" : null);
  if (!r || "error" in r) {
    status.textContent = r ? translateError(r.error) : "";
    status.className = r ? "status err" : "status";
    $("key-out").replaceChildren();
    return;
  }
  const read = r.keys.filter((x) => "problems" in x);
  const n = read.length, unread = r.keys.length - n;
  const k = read.filter((x) => x.problems.some((p) => p.bad)).length;
  const verdict = k ? "Bad" : read.some((x) => x.problems.length) ? "Notes" : "Ok";
  // a key that could not be read has no verdict: its card says why
  status.textContent = [
    n ? (r.keys.length > 1 ? t(`keys${verdict}`, { n, k }) : t(`key${verdict}`)) : "",
    unread ? t("keysUnread", { k: unread }) : "",
    r.skipped ? t("keysSkipped", { n: MAX_KEYS, k: r.skipped }) : "",
  ].filter(Boolean).join(" ");
  status.className = `status ${k || unread ? "err" : "ok"}`;
  $("key-out").replaceChildren(...r.keys.map((x, i) => keyCard(x, i, r.keys.length)));
}
$("key-btn").addEventListener("click", async () => {
  const run = ++keyRun;
  const result = await inspectKeys(keyIn.value).catch((e: unknown) => ({ error: (e as Error).message }));
  if (run !== keyRun) return; // edited meanwhile
  keyResult = result;
  renderKeys();
});
keyIn.addEventListener("input", () => { keyRun++; keyResult = null; renderKeys(); });

// ---------- self-test ----------
const stBtn = $<HTMLButtonElement>("st-btn");
let stChecks: readonly SelfCheck[] = [];
let stOutcomes: Outcome[] = [];

function outcomeRow(check: SelfCheck, o: Outcome): HTMLLIElement {
  const row = document.createElement("li");
  const body = Object.assign(document.createElement("span"), { textContent: check.name ?? t(`st.${check.check!}`) });
  const extra = o.reason ? t(`st.reason.${o.reason}`, { detail: o.detail ?? "" }) : check.name ? check.source ?? t("st.fresh") : "";
  if (extra) body.append(document.createElement("br"), Object.assign(document.createElement("small"), { textContent: extra }));
  row.append(Object.assign(document.createElement("b"), { className: o.state, textContent: t(`st.${o.state}`) }), body);
  return row;
}
function renderSelfTest(): void {
  const n = stChecks.length, done = stOutcomes.length;
  const count = (state: Outcome["state"]): number => stOutcomes.filter((o) => o.state === state).length;
  const failed = count("fail"), missing = count("unsupported");
  const status = $("st-status");
  if (!n) return;
  status.className = failed ? "status err" : done === n ? "status ok" : "status";
  const text = done < n ? t("stRunning", { n })
    : failed ? t("stFailed", { k: failed, n })
    : missing ? t("stPassedBut", { n: n - missing, k: missing })
    : t("stPassed", { n });
  if (status.textContent !== text) status.textContent = text; // screen readers announce every write
  const groups = [...new Set(stChecks.slice(0, done).map((c) => c.group))].map((group) => {
    const box = document.createElement("div");
    const list = Object.assign(document.createElement("ul"), { className: "results" });
    list.setAttribute("role", "list"); // Safari drops the role of a list without markers
    list.append(...stOutcomes.flatMap((o, i) => (stChecks[i]!.group === group ? [outcomeRow(stChecks[i]!, o)] : [])));
    box.append(Object.assign(document.createElement("h3"), { textContent: t(`st.group.${group}`) }), list);
    return box;
  });
  $("st-out").replaceChildren(...groups);
}
stBtn.addEventListener("click", async () => {
  if (isBusy(stBtn)) return;
  setBusy(stBtn, true);
  try {
    const { SELF_CHECKS, runCheck } = await import("./selftest.ts"); // loaded on first use
    stChecks = SELF_CHECKS;
    stOutcomes = [];
    renderSelfTest();
    for (const check of SELF_CHECKS) {
      await new Promise((ok) => setTimeout(ok, 0)); // let the page paint and answer clicks
      stOutcomes.push(await runCheck(check));
      renderSelfTest();
    }
  } catch (e) {
    $("st-status").textContent = errText(e);
    $("st-status").className = "status err";
  } finally {
    setBusy(stBtn, false);
  }
});

// ---------- breach check ----------
const pwnedBtn = $<HTMLButtonElement>("pwned-btn");
const pwnedOut = $("pwned-out");
pw.addEventListener("input", () => { pwnedOut.textContent = ""; fieldError("pw", null); });
pwnedBtn.addEventListener("click", async () => {
  if (isBusy(pwnedBtn)) return;
  if (!pw.value) {
    pwnedOut.textContent = t("typeFirst");
    pwnedOut.className = "status err";
    fieldError("pw", "pwned-out");
    return;
  }
  setBusy(pwnedBtn, true);
  pwnedOut.textContent = t("checking");
  pwnedOut.className = "status";
  try {
    const n = await pwnedCount(pw.value);
    pwnedOut.textContent = n ? t("pwned", { n: fmt(n) }) : t("notPwned");
    pwnedOut.className = `status ${n ? "err" : "ok"}`;
  } catch (e) {
    pwnedOut.textContent = navigator.onLine ? t("checkFailed", { msg: errText(e) }) : t("offline");
    pwnedOut.className = "status err";
  } finally {
    setBusy(pwnedBtn, false);
  }
});

// ---------- passphrase ----------
// Flow: ask whether the user has a word file -> load it (or pick a built-in list) -> generate,
// optionally with hand-chosen words from the list.
const ppLang = $<HTMLSelectElement>("pp-lang");
const ppSep = $<HTMLSelectElement>("pp-sep");
const ppCount = $<HTMLInputElement>("pp-count");
const ppCap = $<HTMLInputElement>("pp-cap");
const ppNum = $<HTMLInputElement>("pp-num");
const ppWords = $<HTMLTextAreaElement>("pp-words");
const ppFile = $<HTMLInputElement>("pp-file");
const ppSearch = $<HTMLInputElement>("pp-search");
const ppNext = $<HTMLButtonElement>("pp-file-next");
const CHIP_LIMIT = 300;
const TARGET_BITS = 77;
let countTouched = false;

const lists: Partial<Record<"en" | "tr", readonly string[]>> = {};
let source: "en" | "tr" | "custom" = "en";
let customWords: readonly string[] = [];
let customName = "";
let words: readonly string[] = [];
const chosen: string[] = [];

async function builtinList(lang: "en" | "tr"): Promise<readonly string[]> {
  // loaded on first use so the other tabs do not pay for ~12 KB of words
  lists[lang] ??= lang === "tr" ? (await import("./wordlists/tr.ts")).default : (await import("./wordlists/en.ts")).default;
  return lists[lang]!;
}
/**
 * Shows one step. The focus moves into it if the button that led here is hidden now, but it is
 * never taken from someone who went on typing elsewhere while a word list was loading.
 */
function step(name: "start" | "file" | "main"): void {
  const from = document.activeElement;
  const lost = !from || from === document.body || ["pp-start", "pp-filestep", "pp-main"].some((id) => id !== PP_STEP[name] && $(id).contains(from));
  $("pp-start").hidden = name !== "start";
  $("pp-filestep").hidden = name !== "file";
  $("pp-main").hidden = name !== "main";
  if (lost) $({ start: "pp-ask", file: "pp-file-title", main: source === "custom" ? "pp-change" : "pp-lang" }[name]).focus();
}
const PP_STEP = { start: "pp-start", file: "pp-filestep", main: "pp-main" };
const locale = (): string => (source === "tr" ? "tr" : "en");

async function useSource(next: typeof source): Promise<void> {
  // reset before the (possibly slow) list load, so a search typed meanwhile is kept
  source = next;
  chosen.length = 0;
  ppSearch.value = "";
  const list = next === "custom" ? customWords : await builtinList(next);
  if (source !== next) return; // another switch won
  words = list;
  if (!countTouched) {
    // enough random words for about 77 bits, until the user picks a count themselves
    ppCount.value = String(Math.min(12, Math.max(3, Math.ceil(TARGET_BITS / Math.log2(Math.max(2, list.length))))));
    $("pp-count-v").textContent = ppCount.value;
  }
  ppLang.hidden = next === "custom";
  if (next !== "custom") ppLang.value = next;
  renderSource();
  step("main");
  renderChips();
  makePassphrase();
}

let lastEntropy: number | null = null;
function renderSource(): void {
  $("pp-source").textContent = source === "custom"
    ? (customName ? t("usingFileNamed", { name: customName }) : t("usingFile"))
    : t("usingBuiltin");
  $("pp-list").textContent = t("nWords", { n: fmt(words.length) });
  // read the words with the voice of their language; that of the user's own file is unknown
  for (const id of ["pp-out", "pp-chips", "pp-picked"]) $(id).lang = source === "custom" ? "" : source;
}
function renderPpStats(): void {
  if (lastEntropy === null) return;
  const count = Number(ppCount.value);
  $("pp-entropy").textContent = bits(lastEntropy);
  $("pp-time").textContent = crackText(lastEntropy);
  const warn: string[] = [];
  if (chosen.length) warn.push(t("ownPicks", { k: chosen.length, n: count }));
  if (lastEntropy < 50) warn.push(t("lowEntropy"));
  $("pp-warn").replaceChildren(...warn.map(li));
}

function makePassphrase(): void {
  const count = Number(ppCount.value);
  try {
    const r = generatePassphrase({
      words, count, separator: ppSep.value, capitalize: ppCap.checked, addNumber: ppNum.checked,
      locale: locale(), include: chosen,
    });
    $("pp-out").textContent = r.phrase;
    lastEntropy = r.entropy;
    renderPpStats();
  } catch (e) {
    lastEntropy = null;
    $("pp-out").textContent = errText(e);
    ["pp-entropy", "pp-time"].forEach((id) => { $(id).textContent = "–"; });
    $("pp-warn").replaceChildren();
  }
}

function chip(word: string, pressed: boolean, onClick: () => void): HTMLButtonElement {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = word;
  b.setAttribute("aria-pressed", String(pressed));
  b.addEventListener("click", onClick);
  return b;
}
function togglePick(word: string): void {
  const i = chosen.indexOf(word);
  if (i >= 0) chosen.splice(i, 1);
  else if (chosen.length < Number(ppCount.value)) chosen.push(word);
  else {
    $("pp-picked-count").textContent = t("pickLimit", { n: ppCount.value });
    announce(() => t("pickLimit", { n: ppCount.value }), 100);
    return;
  }
  renderChips();
  makePassphrase();
}
function renderChips(): void {
  // the chips are rebuilt: remember which one has the keyboard focus
  const active = document.activeElement as HTMLElement | null;
  const box = active?.closest<HTMLElement>(".chips");
  const word = active?.textContent;
  const index = box ? [...box.children].indexOf(active!) : -1;
  const q = ppSearch.value.trim().toLocaleLowerCase(locale());
  const matches = q ? words.filter((w) => w.includes(q)) : words;
  const shown = matches.slice(0, CHIP_LIMIT);
  $("pp-chips").replaceChildren(...shown.map((w) => chip(w, chosen.includes(w), () => togglePick(w))));
  $("pp-chips-more").textContent = !matches.length
    ? t("noMatch")
    : matches.length > shown.length
      ? t("showing", { k: fmt(shown.length), n: fmt(matches.length) })
      : `${t("nWords", { n: fmt(matches.length) })}.`;
  $("pp-picked").replaceChildren(...chosen.map((w) => chip(w, true, () => togglePick(w))));
  $("pp-picked-count").textContent = t("pickedCount", { k: chosen.length, n: ppCount.value });
  if (box) {
    const chips = [...box.children] as HTMLElement[];
    // a removed pick hands the focus to its neighbour, the last one to the count above
    (chips.find((c) => c.textContent === word) ?? chips[Math.min(index, chips.length - 1)] ?? $("pp-picked-count")).focus({ preventScroll: true });
  }
  if (active === $("pp-clear") && !chosen.length) $("pp-picked-count").focus();
  $("pp-clear").hidden = chosen.length === 0;
}

const clearWordErrors = (): void => ["pp-file", "pp-words"].forEach((id) => fieldError(id, null));
function loadCustom(text: string, field: "pp-file" | "pp-words"): void {
  const s = $("pp-custom-status");
  clearWordErrors();
  ppNext.disabled = true;
  if (!text.trim()) { s.textContent = ""; return; }
  try {
    const r = parseWordlist(text);
    customWords = r.words;
    const extra = [r.duplicates && t("dupes", { n: r.duplicates }), r.skipped && t("skipped", { n: r.skipped })].filter(Boolean).join(", ");
    s.textContent = `${t("found", { n: fmt(r.words.length) })}${extra ? ` (${extra})` : ""}.`;
    if (r.words.length < MIN_WORDS_IN_LIST) {
      s.textContent += ` ${t("addMore", { n: MIN_WORDS_IN_LIST - r.words.length })}`;
      s.className = "status err";
      fieldError(field, "pp-custom-status");
    } else {
      s.className = "status ok";
      ppNext.disabled = false;
    }
  } catch (e) {
    customWords = [];
    s.textContent = errText(e);
    s.className = "status err";
    fieldError(field, "pp-custom-status");
  }
}

$("pp-yes").addEventListener("click", () => step("file"));
$("pp-no").addEventListener("click", () => useSource(ppLang.value === "tr" ? "tr" : "en"));
$("pp-file-back").addEventListener("click", () => step("start"));
ppNext.addEventListener("click", () => useSource("custom"));
$("pp-change").addEventListener("click", () => step("start"));
ppLang.addEventListener("change", () => useSource(ppLang.value === "tr" ? "tr" : "en"));
ppFile.addEventListener("change", async () => {
  const f = ppFile.files?.[0];
  if (!f) return;
  const s = $("pp-custom-status");
  clearWordErrors();
  if (!/\.txt$/i.test(f.name) && f.type !== "text/plain") {
    s.textContent = t("onlyTxt");
    s.className = "status err";
    fieldError("pp-file", "pp-custom-status");
    return;
  }
  if (f.size > 5 * 1024 * 1024) {
    s.textContent = t("fileLimit");
    s.className = "status err";
    fieldError("pp-file", "pp-custom-status");
    return;
  }
  customName = f.name;
  $("pp-file-label").textContent = f.name;
  ppWords.value = await f.text();
  loadCustom(ppWords.value, "pp-file");
});
let typing: ReturnType<typeof setTimeout> | undefined;
ppWords.addEventListener("input", () => {
  customName = "";
  clearTimeout(typing);
  typing = setTimeout(() => loadCustom(ppWords.value, "pp-words"), 250);
});
[ppSep, ppCap, ppNum].forEach((el) => el.addEventListener("change", makePassphrase));
ppCount.addEventListener("input", () => {
  countTouched = true;
  $("pp-count-v").textContent = ppCount.value;
  chosen.splice(Number(ppCount.value)); // drop picks that no longer fit
  renderChips();
  makePassphrase();
});
ppSearch.addEventListener("input", () => { renderChips(); announce(() => $("pp-chips-more").textContent); });
$("pp-clear").addEventListener("click", () => { chosen.length = 0; renderChips(); makePassphrase(); });
$("pp-btn").addEventListener("click", makePassphrase);
$("pp-copy").addEventListener("click", (e) => copy($("pp-out").textContent ?? "", e.currentTarget as HTMLElement, true));

// ---------- installable, offline app ----------
if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost")) {
  // check for a new service worker on every load, so fixes to sw.js itself arrive promptly
  navigator.serviceWorker.register(scriptURL("./sw.js")).then((r) => r.update()).catch(() => { /* the app still works online */ });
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

// ---------- split a secret ----------
const splitIn = $<HTMLTextAreaElement>("split-in");
const splitFile = $<HTMLInputElement>("split-file");
const splitTotal = $<HTMLSelectElement>("split-total");
const splitNeeded = $<HTMLSelectElement>("split-needed");
const joinIn = $<HTMLTextAreaElement>("join-in");
const joinFile = $<HTMLInputElement>("join-file");
const joinOut = $<HTMLTextAreaElement>("join-out");
const MOST_PARTS = 10;
let parts: { texts: string[]; needed: number } | null = null;

function numbers(select: HTMLSelectElement, to: number, value: number): void {
  select.replaceChildren(...Array.from({ length: to - 1 }, (_, i) => new Option(String(i + 2))));
  select.value = String(Math.min(value, to));
}
numbers(splitTotal, MOST_PARTS, 5);
numbers(splitNeeded, 5, 3);

function setStatus(id: string, text: string, ok: boolean): void {
  $(id).textContent = text;
  $(id).className = `status ${ok ? "ok" : "err"}`;
}
/** What is saved for one part: the part itself in short lines, and how to use it for whoever finds it. */
function partFile(text: string, n: number, total: number, needed: number): string {
  const note = t("partNote", { n, total, needed, url: "https://shizukaprotect.github.io/frostkey/#split" });
  return `${note.split("\n").map((line) => `# ${line}`).join("\n")}\n${text.replace(/(.{64})(?=.)/g, "$1\n")}\n`;
}
function renderParts(): void {
  const { texts, needed } = parts ?? { texts: [], needed: 0 };
  $("split-out").replaceChildren(...texts.map((text, i) => {
    const name = t("partOf", { n: i + 1, total: texts.length });
    const button = (label: string, press: (b: HTMLElement) => void): HTMLButtonElement => {
      const b = Object.assign(document.createElement("button"), { type: "button", className: "ghost small", textContent: label });
      b.setAttribute("aria-label", `${label}: ${name}`);
      b.addEventListener("click", () => press(b));
      return b;
    };
    const row = document.createElement("div");
    row.className = "row";
    row.append(
      button(t("copy"), (b) => { void copy(text, b, true); }),
      button(t("save"), () => download(new Blob([partFile(text, i + 1, texts.length, needed)], { type: "text/plain" }), `frostkey-part-${i + 1}-of-${texts.length}.txt`)),
    );
    const code = Object.assign(document.createElement("p"), { className: "mono part", textContent: text, translate: false });
    const item = document.createElement("li");
    item.append(Object.assign(document.createElement("h3"), { textContent: name }), code, row);
    return item;
  }));
}
function forgetParts(): void {
  parts = null;
  renderParts();
  $("split-status").textContent = "";
  fieldError("split-in", null);
}
function forgetJoined(): void {
  joinOut.value = "";
  $("join-result").hidden = true;
  $("join-status").textContent = "";
  fieldError("join-in", null);
}
splitIn.addEventListener("input", forgetParts);
joinIn.addEventListener("input", forgetJoined);
splitNeeded.addEventListener("change", forgetParts);
splitTotal.addEventListener("change", () => {
  numbers(splitNeeded, Number(splitTotal.value), Number(splitNeeded.value));
  forgetParts();
});
/** Reads small text files; a file that is not text would come back damaged, so it is refused. */
async function readTexts(input: HTMLInputElement, most: number, statusId: string): Promise<string[] | null> {
  const files = [...input.files ?? []];
  input.value = ""; // so that the same file can be picked again
  try {
    if (files.some((f) => f.size > most)) throw new Error("the secret is too long to split (limit 4096 bytes)");
    return await Promise.all(files.map(async (f) => new TextDecoder("utf-8", { fatal: true }).decode(await f.arrayBuffer())));
  } catch (e) {
    setStatus(statusId, e instanceof TypeError ? t("notText") : errText(e), false);
    return null;
  }
}
splitFile.addEventListener("change", async () => {
  forgetParts();
  const texts = await readTexts(splitFile, MAX_SECRET, "split-status");
  if (texts?.[0] !== undefined) splitIn.value = texts[0];
});
joinFile.addEventListener("change", async () => {
  forgetJoined();
  const texts = await readTexts(joinFile, 4 * MAX_SECRET, "join-status");
  if (texts) joinIn.value = [joinIn.value.trim(), ...texts].filter(Boolean).join("\n");
});
$("split-btn").addEventListener("click", () => {
  forgetParts();
  try {
    const needed = Number(splitNeeded.value);
    parts = { texts: splitSecret(new TextEncoder().encode(splitIn.value), needed, Number(splitTotal.value)), needed };
    renderParts();
    setStatus("split-status", t("splitDone", { total: parts.texts.length, needed }), true);
  } catch (e) {
    setStatus("split-status", errText(e), false);
    fieldError("split-in", "split-status");
  }
});
$("join-btn").addEventListener("click", () => {
  forgetJoined();
  try {
    const r = combineParts(joinIn.value);
    if (!("secret" in r)) throw new Error(`parts missing: ${r.have} of ${r.needed}`);
    joinOut.value = new TextDecoder().decode(r.secret);
    $("join-result").hidden = false;
    setStatus("join-status", t("joinDone"), true);
  } catch (e) {
    setStatus("join-status", errText(e), false);
    fieldError("join-in", "join-status");
  }
});
$("join-copy").addEventListener("click", (e) => copy(joinOut.value, e.currentTarget as HTMLElement, true));
$("join-save").addEventListener("click", () => download(new Blob([joinOut.value], { type: "text/plain" }), "frostkey-secret.txt"));

// ---------- language switch ----------
// Re-render everything that was built from translated strings, without regenerating any values.
const langButtons = document.querySelectorAll<HTMLButtonElement>(".lang button");
function markLang(): void {
  langButtons.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset["lang"] === lang())));
}
langButtons.forEach((b) => b.addEventListener("click", () => {
  setLang(b.dataset["lang"] === "tr" ? "tr" : "en" satisfies Lang);
  markLang();
  renderStrength();
  $("pw-toggle").textContent = pw.type === "password" ? t("show") : t("hide");
  pwnedOut.textContent = "";
  renderJwt();
  renderKeys();
  renderParts();
  renderSelfTest();
  renderHashes(hashIn.value);
  showLock();
  if (picked) fileBtn.textContent = picked.encrypted ? t("decDownload") : t("encDownload");
  if (words.length) { renderSource(); renderChips(); renderPpStats(); }
  ["enc-status", "file-status", "split-status", "join-status", "pp-custom-status"].forEach((id) => { $(id).textContent = ""; });
  clearEncErrors();
  clearFileErrors();
  clearWordErrors();
  ["pw", "split-in", "join-in"].forEach((id) => fieldError(id, null));
}));
markLang();
