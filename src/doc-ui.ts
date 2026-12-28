// The "Check a document" tool.
import { inspectDocument, type DocReport } from "./doc.ts";
import { lang, t } from "./i18n.ts";
import { $, copyRow, errText, fillTool, setStatus } from "./ui.ts";

const pick = $<HTMLInputElement>("doc-file");
let report: DocReport | null = null, run = 0;

type Finding = DocReport["findings"][number];
const sentence = (f: Finding): string => (f.detail ? t(`doc.${f.code}`) : t(`doc.${f.code}`).replace(/:$/, "."));
/** A finding in one line. */
export const findingText = (f: Finding): string => (f.detail ? `${sentence(f)} ${f.detail.slice(0, 100)}` : sentence(f));
export function renderDoc(): void {
  const r = report;
  $("doc-status").textContent = "";
  $("doc-links").hidden = !r?.links.length;
  $("doc-code").hidden = !r?.macros.length;
  $("doc-macros").textContent = r?.macros.map((m) => `' ${m.name}\n${m.code}`).join("\n\n").slice(0, 300_000) ?? "";
  $("doc-notes").replaceChildren(...[...r?.findings ?? []].sort((a, b) => Number(b.bad) - Number(a.bad)).map((f) => {
    const item = Object.assign(document.createElement("li"), { className: f.bad ? "bad" : "", textContent: sentence(f) });
    if (f.detail) item.append(" ", Object.assign(document.createElement("code"), { textContent: f.detail, translate: false }));
    return item;
  }));
  $("doc-out").replaceChildren(...(r ? r.about.map(({ key, value }) => copyRow(t(`docAbout.${key}`), typeof value === "string" ? value : value.toLocaleString(lang() === "tr" ? "tr-TR" : "en-GB", { dateStyle: "medium", timeStyle: "short" }))) : []));
  if (!r) return;
  const bad = r.findings.some((f) => f.bad);
  setStatus("doc-status", t(bad ? "docBad" : r.findings.length ? "docSome" : "docNone", { kind: r.kind }), !bad);
  $("doc-links").textContent = t("docLinks", { n: r.links.length });
}
pick.addEventListener("change", async () => {
  const file = pick.files?.[0], mine = ++run;
  report = null;
  renderDoc();
  if (!file) return;
  setStatus("doc-status", t("working"), true);
  try {
    if (file.size > 150 * 1024 * 1024) throw new Error("documents can have up to 150 MB");
    const next = await inspectDocument(new Uint8Array(await file.arrayBuffer()));
    if (mine !== run) return;
    report = next;
    renderDoc();
  } catch (e) { if (mine === run) setStatus("doc-status", errText(e instanceof RangeError ? new Error("the document is damaged") : e), false); }
});
$("doc-links").addEventListener("click", () => {
  if (!report) return;
  fillTool("link", report.links.slice(0, 30).join("\n"));
  location.hash = "link";
});
