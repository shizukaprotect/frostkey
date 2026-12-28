// "Find a tool": a window over the page, opened with Ctrl+K, / or a button. Arrows choose, Enter opens.
import { fold, t } from "./i18n.ts";
import { tools } from "./home.ts";
import { $, announce } from "./ui.ts";

const window_ = $<HTMLDialogElement>("palette");
const field = $<HTMLInputElement>("palette-in");
const list = $("palette-list");
let chosen = 0;

function rows(): HTMLElement[] { return [...list.children] as HTMLElement[]; }
function choose(index: number): void {
  const all = rows();
  chosen = all.length ? (index + all.length) % all.length : 0;
  all.forEach((row, i) => row.setAttribute("aria-selected", String(i === chosen)));
  const row = all[chosen];
  if (row) field.setAttribute("aria-activedescendant", row.id);
  else field.removeAttribute("aria-activedescendant");
  row?.scrollIntoView({ block: "nearest" });
}
function go(id: string): void {
  window_.close();
  location.hash = id;
}
function search(): void {
  const wanted = fold(field.value).split(/\s+/).filter(Boolean);
  // a hit in the name comes before one in the description or the hidden words
  const found = tools()
    .map((tool) => ({ tool, name: fold(tool.name), text: fold(`${tool.name} ${tool.about} ${tool.group} ${tool.words}`) }))
    .filter(({ text }) => wanted.every((word) => text.includes(word)))
    .sort((a, b) => Number(wanted.some((w) => b.name.startsWith(w))) - Number(wanted.some((w) => a.name.startsWith(w))));
  list.replaceChildren(...found.map(({ tool }) => {
    const row = document.createElement("li");
    row.id = `find-${tool.id}`;
    row.setAttribute("role", "option");
    row.append(
      tool.icon.cloneNode(true),
      Object.assign(document.createElement("b"), { textContent: tool.name }),
      Object.assign(document.createElement("span"), { textContent: tool.about }),
    );
    row.addEventListener("click", () => go(tool.id));
    return row;
  }));
  $("palette-none").hidden = found.length > 0;
  choose(0);
  if (field.value) announce(() => t("toolsFound", { n: found.length }));
}
function openPalette(): void {
  if (window_.open) return;
  field.value = "";
  search();
  window_.showModal();
}
field.addEventListener("input", search);
field.addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") choose(chosen + 1);
  else if (e.key === "ArrowUp") choose(chosen - 1);
  else if (e.key === "Enter") rows()[chosen]?.click();
  else return;
  e.preventDefault();
});
window_.addEventListener("click", (e) => { if (e.target === window_) window_.close(); }); // the dark area around it
for (const button of document.querySelectorAll("[data-find]")) button.addEventListener("click", openPalette);
document.addEventListener("keydown", (e) => {
  const typing = (e.target as HTMLElement).closest("input:not([type=checkbox], [type=range], [type=file]), textarea, select");
  const asked = (e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey)
    || (e.key === "/" && !typing && !e.ctrlKey && !e.altKey && !e.metaKey);
  if (!asked) return;
  e.preventDefault();
  openPalette();
});
