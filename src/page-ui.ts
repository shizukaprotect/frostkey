// The "Locked page" tool.
import { analyzePassword } from "./core.ts";
import { lang, t } from "./i18n.ts";
import { lockedPage, MAX_PAGE_FILE } from "./page.ts";
import { $, download, errText, isBusy, setBusy, setStatus } from "./ui.ts";

const button = $("page-btn");
const value = (id: string): string => $<HTMLInputElement>(id).value;
export function renderPage(): void { $("page-status").textContent = ""; }

button.addEventListener("click", async () => {
  if (isBusy(button)) return;
  setBusy(button, true);
  setStatus("page-status", t("working"), true);
  try {
    const file = $<HTMLInputElement>("page-file").files?.[0], password = value("page-pw"), title = value("page-title").trim(), hint = value("page-hint").trim();
    if (file && file.size > MAX_PAGE_FILE) throw new Error("the file can have up to 25 MB");
    if (hint && password && hint.toLowerCase().includes(password.toLowerCase())) throw new Error("the hint contains the password");
    const html = await lockedPage(
      { note: value("page-note"), ...(file ? { file: { name: file.name, type: file.type, data: new Uint8Array(await file.arrayBuffer()) } } : {}) }, password,
      { lang: lang(), title: title || t("pageTitle"), intro: t("pageIntro"), password: t("pagePassword"), open: t("pageOpen"), working: t("working"), wrong: t("pageWrong"), save: t("photoSave"), old: t("pageOld"), hint: hint && t("pageHint", { hint }) });
    const name = `${(title || t("pageFile")).replace(/[\\/:*?"<>|\u0000-\u001f]+/g, " ").trim().slice(0, 80) || "page"}.html`;
    download(new Blob([html], { type: "text/html" }), name);
    // whoever has the file can try passwords without end
    const weak = analyzePassword(password).score < 3;
    setStatus("page-status", t(weak ? "pageWeak" : "pageDone", { name }), !weak);
  } catch (e) {
    setStatus("page-status", errText(e), false);
  } finally { setBusy(button, false); }
});
