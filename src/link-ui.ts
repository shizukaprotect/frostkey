// The "Check a link" tool.
import { t } from "./i18n.ts";
import { inspectLink, linksIn, type Report } from "./link.ts";
import { $, announce, copyRow, errText, setStatus } from "./ui.ts";

const field = $<HTMLTextAreaElement>("link-in");
const line = (className: string, text: string): HTMLElement => Object.assign(document.createElement("p"), { className, textContent: text });

function card(r: Report): HTMLElement {
  const item = document.createElement("li"), host = Object.assign(document.createElement("p"), { className: "host mono" });
  host.translate = false;
  if (r.owner) {
    // the part that counts stands out from what comes before it
    host.append(r.host.slice(0, r.host.lastIndexOf(r.owner)), Object.assign(document.createElement("b"), { textContent: r.owner }), r.host.slice(r.host.lastIndexOf(r.owner) + r.owner.length));
  } else host.textContent = r.text.slice(0, 200);
  item.append(host);
  const list = Object.assign(document.createElement("ul"), { className: "notes" });
  for (const f of [...r.findings].sort((a, b) => Number(b.bad) - Number(a.bad))) {
    list.append(Object.assign(document.createElement("li"), { className: f.bad ? "bad" : "", textContent: t(`link.${f.code}`, { name: f.name ?? "", owner: r.owner }) }));
  }
  item.append(list);
  if (!r.findings.length) item.append(line("hint", t("linkNothing")));
  const rows = document.createElement("tbody");
  if (r.target) rows.append(copyRow(t("linkTarget"), r.target));
  if (r.clean) rows.append(copyRow(t("linkClean"), r.clean));
  if (rows.children.length) {
    const table = Object.assign(document.createElement("table"), { className: "hashes" });
    table.append(rows);
    item.append(table);
  }
  return item;
}
export function renderLinks(): void {
  const links = linksIn(field.value), reports: Report[] = [];
  $("link-status").textContent = "";
  let failed: unknown = null;
  for (const link of links) try { reports.push(inspectLink(link)); } catch (e) { failed = e; }
  if (field.value.trim() && !reports.length) setStatus("link-status", failed ? errText(failed) : t("linkNone"), false);
  if (reports.length) {
    const bad = reports.filter((r) => r.findings.some((f) => f.bad)).length;
    setStatus("link-status", bad ? t("linkBad", { n: bad, all: reports.length }) : t("linkSeen", { all: reports.length }), !bad);
  }
  $("link-out").replaceChildren(...reports.map(card));
}
field.addEventListener("input", () => { renderLinks(); announce(() => $("link-status").textContent ?? ""); });
