// Helpers that every tool of the page shares: finding elements, status lines, copying, saving, and
// what assistive technology gets to hear.
import { detectLang, setLang, t, translateError } from "./i18n.ts";

setLang(detectLang()); // here, because every tool imports this file before it writes anything

export const errText = (e: unknown): string => translateError((e as Error).message);
/** Typed getElementById: fails loudly if the markup and the script drift apart. */
export function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element #${id}`);
  return el as T;
}
// ---------- assistive technology ----------
/**
 * Says something once through a hidden status line, for changes that are visible but have no status
 * line of their own. A newer message replaces a waiting one, so typing gives one message at the end.
 */
let announceTimer: ReturnType<typeof setTimeout> | undefined;
export function announce(text: () => string, delay = 1000): void {
  clearTimeout(announceTimer);
  $("announce").textContent = ""; // the same message twice must still be a change
  announceTimer = setTimeout(() => { $("announce").textContent = text(); }, delay);
}
/** Marks a field as the cause of the error in a status line, or removes the mark. */
export function fieldError(id: string, statusId: string | null): void {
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
export function setBusy(button: HTMLElement, busy: boolean): void {
  if (busy) button.setAttribute("aria-disabled", "true");
  else button.removeAttribute("aria-disabled");
}
export const isBusy = (button: HTMLElement): boolean => button.getAttribute("aria-disabled") === "true";

export function setStatus(id: string, text: string, ok: boolean): void {
  $(id).textContent = text;
  $(id).className = `status ${ok ? "ok" : "err"}`;
}
export function download(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
// Secrets (generated passwords and passphrases) are wiped from the clipboard after a while, so
// they do not linger there or in a clipboard history. The clipboard is only read back where the
// browser already allows it without asking; otherwise it is cleared as long as FrostKey was the
// last to copy. Browsers refuse clipboard writes from a page without focus, so a clear that comes
// due in the background waits for the page to get focus back.
const CLIP_CLEAR_S = 45;
let clipSecret: string | null = null;
let clipTimer: ReturnType<typeof setTimeout> | undefined;
export async function clearClipboard(): Promise<void> {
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
export async function copy(text: string, button?: HTMLElement, secret = false): Promise<void> {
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

/** A row of a table of hashes, fingerprints or keys: a click on the value or its button copies it. */
export function copyRow(label: string, value: string, secret = false): HTMLTableRowElement {
  const row = document.createElement("tr");
  const head = Object.assign(document.createElement("th"), { scope: "row", textContent: label });
  const text = Object.assign(document.createElement("span"), { textContent: value, title: t("clickToCopy") });
  const button = Object.assign(document.createElement("button"), { type: "button", className: "ghost", textContent: t("copy") });
  button.setAttribute("aria-label", t("copyNamed", { name: label }));
  for (const el of [text, button]) el.addEventListener("click", () => copy(value, button, secret));
  const cell = document.createElement("td");
  cell.append(text, button);
  row.append(head, cell);
  return row;
}

/** Where each tool takes text from another one. */
export const TOOL_FIELDS: Record<string, string> = { jwt: "jwt-in", otp: "otp-in", key: "key-in", encrypt: "enc-in", split: "join-in", sign: "check-key", link: "link-in", cert: "cert-in", send: "send-in" };
const MORE_FIELDS: Record<string, string> = { convert: "conv-in", leak: "leak-in", qr: "qr-in", hash: "hash-in" };
export function fillTool(tool: string, text: string): void {
  const field = $<HTMLInputElement | HTMLTextAreaElement>((TOOL_FIELDS[tool] ?? MORE_FIELDS[tool])!);
  field.value = text;
  field.dispatchEvent(new Event("input"));
}
const FILE_FIELDS: Record<string, string> = {
  photo: "photo-in", scan: "scan-file", doc: "doc-file", vault: "vault-file", encrypt: "file-in", cert: "cert-file", leak: "leak-file", hash: "hash-file", sign: "check-sig",
};
/** Puts a file into the field of a tool, as if it had been picked there. */
export function giveFile(tool: string, file: File): void {
  const field = $<HTMLInputElement>(FILE_FIELDS[tool]!), carrier = new DataTransfer();
  carrier.items.add(file);
  field.files = carrier.files;
  field.dispatchEvent(new Event("change"));
}
