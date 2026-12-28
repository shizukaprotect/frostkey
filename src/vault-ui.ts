// The "Open a vault" tool. The vault is only read, and it is only in the memory of this page: closing it, leaving the
// page or a few minutes in the background locks it again.
import { fold, t } from "./i18n.ts";
import { $, copy, download, errText, fillTool, isBusy, setBusy, setStatus } from "./ui.ts";
import { openVault, type Vault, type VaultEntry } from "./vault.ts";

const button = $("vault-btn"), search = $<HTMLInputElement>("vault-find"), password = $<HTMLInputElement>("vault-pw");
const SHOWN = 100, IDLE = 5 * 60_000;
let vault: Vault | null = null, timer: ReturnType<typeof setTimeout> | undefined;

const small = (label: string, press: (el: HTMLElement) => void, name = label): HTMLButtonElement => {
  const b = Object.assign(document.createElement("button"), { type: "button", className: "ghost", textContent: label });
  if (name !== label) b.setAttribute("aria-label", name);
  b.addEventListener("click", () => press(b));
  return b;
};
/** A line with a value: hidden until asked for, if it is a secret. */
function row(name: string, value: string, secret: boolean): HTMLElement {
  const line = document.createElement("tr"), cell = document.createElement("td"), text = document.createElement("span"), hidden = "••••••••";
  line.append(Object.assign(document.createElement("th"), { scope: "row", textContent: name }), cell);
  text.textContent = secret ? hidden : value;
  text.className = "value";
  cell.append(text);
  if (secret) cell.append(small(t("show"), (el) => {
    const show = text.textContent === hidden;
    text.textContent = show ? value : hidden;
    el.textContent = t(show ? "hide" : "show");
  }));
  cell.append(small(t("copy"), (el) => { void copy(value, el, secret); }, t("copyNamed", { name })));
  return line;
}
function card(e: VaultEntry): HTMLElement {
  const item = document.createElement("li"), details = document.createElement("details"), summary = document.createElement("summary");
  const about = [e.user, ...(e.path.length ? [e.path.join(" / ")] : []), ...(e.expired ? [t("vaultExpired")] : []), ...(e.binned ? [t("vaultBinned")] : [])].filter(Boolean).join(" · ");
  summary.append(Object.assign(document.createElement("b"), { textContent: e.title || t("vaultNoTitle") }), Object.assign(document.createElement("span"), { textContent: about }));
  details.append(summary);
  // written when it is opened, so that closed entries have no secrets in the page
  details.addEventListener("toggle", () => {
    if (!details.open) { for (const el of [...details.children]) if (el !== summary) el.remove(); return; }
    if (details.children.length > 1) return;
    const table = Object.assign(document.createElement("table"), { className: "hashes", translate: false }), body = document.createElement("tbody");
    for (const [name, value, secret] of [[t("vaultUser"), e.user, false], [t("scanWifiPassword"), e.password, true], [t("vaultUrl"), e.url, false], [t("vaultNotes"), e.notes, false], ...e.fields.map((f) => [f.name, f.value, f.secret || /^(otp|TOTP Seed|TimeOtp-Secret.*)$/.test(f.name)] as const)] as const) {
      if (value) body.append(row(name, value, secret));
    }
    table.append(body);
    const more = Object.assign(document.createElement("div"), { className: "choice" });
    if (e.otp) more.append(small(t("vaultOtp"), () => { fillTool("otp", e.otp!); location.hash = "otp"; }));
    for (const f of e.files) more.append(small(t("vaultFile", { name: f.name }), () => download(new Blob([f.data]), f.name.replace(/[\\/:*?"<>|\u0000-\u001f]+/g, "_"))));
    details.append(table, more);
  });
  item.append(details);
  return item;
}
export function renderVault(): void {
  $("vault-open").hidden = !vault;
  $("vault-form").hidden = !!vault;
  if (!vault) { $("vault-out").replaceChildren(); $("vault-count").textContent = ""; return; }
  const words = fold(search.value).split(/\s+/).filter(Boolean);
  const found = vault.entries.filter((e) => { const all = fold([e.title, e.user, e.url, e.notes, ...e.path].join(" ")); return words.every((w) => all.includes(w)); })
    .sort((a, b) => Number(a.binned) - Number(b.binned) || a.title.localeCompare(b.title));
  $("vault-name").textContent = vault.name || "KeePass";
  $("vault-count").textContent = t(found.length > SHOWN ? "vaultMany" : "vaultCount", { n: found.length, shown: SHOWN });
  $("vault-out").replaceChildren(...found.slice(0, SHOWN).map(card));
}
function lock(): void {
  vault = null;
  search.value = password.value = "";
  clearTimeout(timer);
  renderVault();
}
button.addEventListener("click", async () => {
  if (isBusy(button)) return;
  setBusy(button, true);
  setStatus("vault-status", t("working"), true);
  try {
    const file = $<HTMLInputElement>("vault-file").files?.[0], key = $<HTMLInputElement>("vault-key").files?.[0];
    if (!file) throw new Error("choose the vault first");
    if (file.size > 100 * 1024 * 1024) throw new Error("this is not a KeePass vault (.kdbx)");
    const read = async (f: Blob): Promise<Uint8Array<ArrayBuffer>> => new Uint8Array(await f.arrayBuffer());
    vault = await openVault(await read(file), password.value, key ? await read(key) : null);
    password.value = "";
    $("vault-status").textContent = "";
    renderVault();
    search.focus();
  } catch (e) {
    setStatus("vault-status", errText(e instanceof RangeError ? new Error("the vault is damaged") : e), false);
  } finally { setBusy(button, false); }
});
password.addEventListener("keydown", (e) => { if (e.key === "Enter") button.click(); });
search.addEventListener("input", renderVault);
$("vault-lock").addEventListener("click", () => { lock(); password.focus(); });
document.addEventListener("visibilitychange", () => {
  clearTimeout(timer);
  if (document.visibilityState === "hidden" && vault) timer = setTimeout(() => { lock(); setStatus("vault-status", t("vaultLocked"), true); }, IDLE);
});
addEventListener("pagehide", lock); // not even in the page cache of the browser
