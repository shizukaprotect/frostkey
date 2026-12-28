// The shell around the tools: the start page with its cards and stars, the menu at the side, and the
// addresses. Each tool is a section with its own address (#jwt), so links, bookmarks and the Back
// button work. The cards in index.html are the only list of tools; the menu is made from them.
import { siteTitle, t } from "./i18n.ts";
import { $ } from "./ui.ts";

const STARS = "frostkey.stars";
const HOME = "home";
const starred = $("tools-starred");
const cards = [...document.querySelectorAll<HTMLElement>("#home [data-tool]")];
/** Where each card belongs when it has no star. */
const places = new Map(cards.map((card) => [card, card.parentElement!]));
const nameOf = (card: HTMLElement): string => card.querySelector("b")!.textContent ?? "";
const groupOf = (card: HTMLElement): string => places.get(card)!.closest(".group")!.querySelector("h2")!.textContent ?? "";

export interface Tool { id: string; name: string; about: string; group: string; words: string; icon: Element }
/** Every tool in the language of the page. */
export const tools = (): Tool[] => cards.map((card) => ({
  id: card.dataset["tool"]!, name: nameOf(card), about: card.querySelector("a > span")!.textContent ?? "",
  group: groupOf(card), words: card.dataset["words"] ?? "", icon: card.querySelector("svg")!,
}));

function readStars(): Set<string> {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(STARS) ?? "[]");
    if (Array.isArray(saved)) return new Set(saved.filter((name) => cards.some((c) => c.dataset["tool"] === name)));
  } catch { /* storage blocked, or not ours */ }
  return new Set();
}
const stars = readStars();

const sections = [...document.querySelectorAll<HTMLElement>("main > section")];
let open = "";

/** Puts every card where it belongs and writes the menu. Also after a change of language. */
export function arrangeHome(): void {
  for (const card of cards) {
    const on = stars.has(card.dataset["tool"]!);
    (on ? starred : places.get(card)!).append(card);
    const star = card.querySelector("button")!;
    star.setAttribute("aria-pressed", String(on));
    star.setAttribute("aria-label", t("star", { tool: nameOf(card) }));
  }
  for (const group of document.querySelectorAll<HTMLElement>("#home .group")) group.hidden = !group.querySelector("[data-tool]");
  const groups = new Map<string, Tool[]>();
  for (const tool of tools()) groups.set(tool.group, [...groups.get(tool.group) ?? [], tool]);
  $("menu").replaceChildren(...[...groups].flatMap(([group, all]) => {
    const list = document.createElement("ul");
    list.append(...all.map((tool) => {
      const link = Object.assign(document.createElement("a"), { href: `#${tool.id}` });
      link.append(tool.icon.cloneNode(true), tool.name);
      const item = document.createElement("li");
      item.append(link);
      return item;
    }));
    return [Object.assign(document.createElement("p"), { textContent: group }), list];
  }));
  markPage();
}
for (const card of cards) {
  const star = card.querySelector("button")!;
  star.addEventListener("click", () => {
    const tool = card.dataset["tool"]!;
    if (!stars.delete(tool)) stars.add(tool);
    try { localStorage.setItem(STARS, JSON.stringify([...stars])); } catch { /* kept until the page is closed */ }
    arrangeHome();
    star.focus(); // the card moved to another group
  });
}

function markPage(): void {
  const card = cards.find((c) => c.dataset["tool"] === open);
  document.title = card ? `${nameOf(card)} · FrostKey` : siteTitle();
  $("crumb").textContent = card ? groupOf(card) : "";
  for (const link of document.querySelectorAll<HTMLAnchorElement>("#menu a")) {
    if (link.hash === `#${open}`) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
}
/** Shows the section that the address names, or the start page. */
function show(): void {
  const asked = location.hash.slice(1);
  const next = sections.some((s) => s.id === asked) ? asked : HOME;
  closeMenu();
  if (next === open) return;
  const before = open;
  open = next;
  for (const s of sections) s.hidden = s.id !== next;
  $("bar").hidden = next === HOME;
  markPage();
  if (!before) return; // the page has just been opened: leave the focus and the scrolling to the browser
  scrollTo(0, 0);
  // what was pressed is hidden now; without this the focus would fall back to the page
  const card = next === HOME ? cards.find((c) => c.dataset["tool"] === before) : undefined;
  (card ? card.querySelector("a")! : $(next)).focus({ preventScroll: next !== HOME });
}

// ---------- the menu on small screens ----------
const side = $("side"), opener = $("menu-open");
function closeMenu(): void {
  if (!side.classList.contains("open")) return;
  side.classList.remove("open");
  opener.setAttribute("aria-expanded", "false");
}
opener.addEventListener("click", () => {
  const on = side.classList.toggle("open");
  opener.setAttribute("aria-expanded", String(on));
  if (on) side.querySelector("a")!.focus();
});
document.addEventListener("click", (e) => { if (!side.contains(e.target as Node) && !opener.contains(e.target as Node)) closeMenu(); });
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || !side.classList.contains("open")) return;
  closeMenu();
  opener.focus();
});

addEventListener("hashchange", show);
arrangeHome();
show();
