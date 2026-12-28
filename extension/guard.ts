// Runs in every page, before its own scripts. When something is pasted that holds a key or password, the page does not
// get it until the person has decided. Nothing is sent or stored but the list of websites where the guard is off.
import { findLeaksNow, redact, type Leak } from "../src/leak.ts";
import { named } from "../src/leak-names.ts";

interface Storage { get(keys: string[]): Promise<Record<string, unknown>>; set(items: Record<string, unknown>): Promise<void> }
interface Extension {
  i18n: { getMessage(name: string, values?: string[]): string; getUILanguage(): string };
  storage: { local: Storage; onChanged: { addListener(f: () => void): void } };
}
const api = ((globalThis as { browser?: Extension }).browser ?? (globalThis as unknown as { chrome: Extension }).chrome);
const say = (name: string, ...values: string[]): string => api.i18n.getMessage(name, values);
/** Looking at more would hold up the page; keys sit in shorter texts. */
const MOST = 300_000;

let off: string[] = [];
const load = (): void => { void api.storage.local.get(["off"]).then(({ off: list }) => { off = Array.isArray(list) ? list.filter((x) => typeof x === "string") : []; }).catch(() => {}); };
load();
api.storage.onChanged.addListener(load);

/** The field that a paste is meant for, also inside open shadow roots. */
function targetOf(e: Event): HTMLElement | null {
  const el = e.composedPath()[0];
  return el instanceof HTMLElement ? el : el instanceof Node ? el.parentElement : null;
}
/** A password belongs into a password field; asking there would only teach people to click it away. */
const isPasswordField = (el: HTMLElement): boolean =>
  el instanceof HTMLInputElement && (el.type === "password" || /password|one-time-code|cc-/.test(el.autocomplete));

let handing = false;
window.addEventListener("paste", (e) => {
  if (!e.isTrusted || handing || off.includes(location.hostname)) return;
  const target = targetOf(e), text = e.clipboardData?.getData("text/plain") ?? "";
  if (!target || text.length < 8 || isPasswordField(target)) return;
  const part = text.slice(0, MOST), leaks = findLeaksNow(part);
  if (!leaks.length) return;
  e.preventDefault();
  e.stopImmediatePropagation();
  const back = remember(target), hidden = redact(part, leaks, say("removed")) + text.slice(MOST);
  void ask(leaks).then((choice) => {
    back();
    if (choice === "safe") insert(target, hidden);
    if (choice === "all") insert(target, text);
  });
}, { capture: true });

/** Remembers the caret; the function puts it back. */
function remember(target: HTMLElement): () => void {
  if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
    const { selectionStart: a, selectionEnd: b } = target;
    return () => { target.focus(); try { target.setSelectionRange(a, b); } catch { /* fields such as e-mail have no caret to set */ } };
  }
  const selection = getSelection(), range = selection?.rangeCount ? selection.getRangeAt(0).cloneRange() : null;
  const editor = target.closest<HTMLElement>("[contenteditable]:not([contenteditable=false])") ?? target;
  return () => { editor.focus(); if (range && selection) { selection.removeAllRanges(); selection.addRange(range); } };
}
/** Hands the text to the page as a paste would: editors with their own handling first, then the browser's. */
function insert(target: HTMLElement, text: string): void {
  handing = true;
  try {
    if (!(target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement)) {
      const data = new DataTransfer();
      data.setData("text/plain", text);
      const paste = new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true, composed: true });
      // some browsers drop the data from an event that a script made; then the page must not see an empty paste
      if (paste.clipboardData?.getData("text/plain") === text && !target.dispatchEvent(paste)) return;
    }
    document.execCommand("insertText", false, text); // keeps the undo history, and tells the page
  } finally { handing = false; }
}

type Choice = "safe" | "all" | "none";
let open: Promise<Choice> | null = null;
function ask(leaks: Leak[]): Promise<Choice> {
  open ??= new Promise<Choice>((done) => {
    // closed, so that the page can neither read the window nor press its buttons
    const host = document.createElement("div"), root = host.attachShadow({ mode: "closed" }), box = document.createElement("dialog");
    const dark = matchMedia("(prefers-color-scheme: dark)").matches;
    const style = (el: HTMLElement, css: string): void => { el.style.cssText = css; }; // the page's policy may forbid style sheets
    const colours = dark ? { back: "#14161e", text: "#eceef4", dim: "#a2a7b8", line: "#2a2d3a", main: "#a899ff", on: "#0c0d12" } : { back: "#fff", text: "#17181c", dim: "#5b5e68", line: "#dcdcd6", main: "#4b3cc4", on: "#fff" };
    style(box, `all:initial;display:block;position:fixed;inset:0;margin:auto;width:min(440px,calc(100vw - 32px));height:fit-content;max-height:calc(100vh - 32px);overflow:auto;box-sizing:border-box;padding:22px;border:1px solid ${colours.line};border-radius:16px;background:${colours.back};color:${colours.text};font:16px/1.5 system-ui,sans-serif;box-shadow:0 20px 60px rgba(0,0,0,.35);z-index:2147483647`);
    const line = (tag: string, text: string, css: string): HTMLElement => { const el = document.createElement(tag); el.textContent = text; style(el, css); box.append(el); return el; };
    const title = line("h1", say("title"), "all:unset;display:block;font:600 19px/1.4 system-ui,sans-serif;margin:0 0 6px");
    title.id = "t";
    box.setAttribute("aria-labelledby", "t");
    line("p", say("where", location.hostname || say("thisPage")), `margin:0 0 12px;color:${colours.dim}`);
    const list = line("ul", "", "margin:0 0 16px;padding:0 0 0 20px");
    const names = [...new Set(leaks.map((l) => named(l.about, api.i18n.getUILanguage().slice(0, 2))))];
    for (const name of names.slice(0, 5)) { const li = document.createElement("li"); li.textContent = name; list.append(li); }
    if (names.length > 5) { const li = document.createElement("li"); li.textContent = "…"; list.append(li); }
    let decided = false;
    const end = (choice: Choice): void => { if (decided) return; decided = true; box.close(); host.remove(); open = null; done(choice); };
    const button = (name: string, main: boolean, press: () => void): HTMLElement => {
      const b = line("button", say(name), `all:unset;display:block;box-sizing:border-box;width:100%;padding:11px 14px;margin:8px 0 0;border-radius:10px;text-align:center;font:600 15px/1.4 system-ui,sans-serif;cursor:pointer;border:1px solid ${main ? colours.main : colours.line};background:${main ? colours.main : "transparent"};color:${main ? colours.on : colours.text}`);
      b.addEventListener("focus", () => { b.style.outline = `3px solid ${colours.main}`; b.style.outlineOffset = "2px"; });
      b.addEventListener("blur", () => { b.style.outline = "none"; });
      b.addEventListener("click", (e) => { if (e.isTrusted) press(); });
      return b;
    };
    const first = button("safe", true, () => end("safe"));
    button("all", false, () => end("all"));
    button("none", false, () => end("none"));
    button("offHere", false, () => {
      off = [...new Set([...off, location.hostname])];
      void api.storage.local.set({ off }).catch(() => {});
      end("all");
    });
    box.addEventListener("cancel", (e) => { e.preventDefault(); end("none"); });
    // keys meant for the window are none of the page's business
    for (const type of ["keydown", "keyup", "keypress", "click", "pointerdown", "mousedown", "focusin"]) host.addEventListener(type, (e) => e.stopPropagation());
    root.append(box);
    document.documentElement.append(host);
    box.showModal();
    first.focus();
  });
  return open;
}
