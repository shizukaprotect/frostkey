// The start page: every tool as a card, in groups, with a search and stars for the ones used most.
// Each tool is a section with its own address (#jwt), so links, bookmarks and the Back button work.
import { fold, siteTitle, t } from "./i18n.ts";
import { $, announce } from "./ui.ts";

const STARS = "frostkey.stars";
const HOME = "home";
const search = $<HTMLInputElement>("tool-search");
const favourites = $("tools-starred");
const cards = [...document.querySelectorAll<HTMLElement>("#home [data-tool]")];
/** Where each card belongs when it has no star. */
const places = new Map(cards.map((card) => [card, card.parentElement!]));
const nameOf = (card: HTMLElement): string => card.querySelector("b")!.textContent ?? "";

function readStars(): Set<string> {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(STARS) ?? "[]");
    if (Array.isArray(saved)) return new Set(saved.filter((name) => cards.some((c) => c.dataset["tool"] === name)));
  } catch { /* storage blocked, or not ours */ }
  return new Set();
}
let stars = readStars();

/** Puts every card where it belongs and hides what the search does not find. Also after a change of language. */
export function arrangeHome(): void {
  const wanted = fold(search.value).split(/\s+/).filter(Boolean);
  for (const card of cards) {
    const starred = stars.has(card.dataset["tool"]!);
    (starred ? favourites : places.get(card)!).append(card);
    const star = card.querySelector("button")!;
    star.setAttribute("aria-pressed", String(starred));
    star.setAttribute("aria-label", t("star", { tool: nameOf(card) }));
    const text = fold(`${card.textContent} ${card.dataset["words"]}`);
    card.hidden = !wanted.every((word) => text.includes(word));
  }
  for (const group of document.querySelectorAll<HTMLElement>("#home .group")) group.hidden = !group.querySelector("[data-tool]:not([hidden])");
  $("tools-none").hidden = cards.some((card) => !card.hidden);
  titlePage();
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
const found = (): HTMLElement[] => [...document.querySelectorAll<HTMLElement>("#home [data-tool]:not([hidden])")];
search.addEventListener("input", () => {
  arrangeHome();
  if (search.value) announce(() => t("toolsFound", { n: found().length }));
});
search.addEventListener("keydown", (e) => {
  const first = found()[0];
  if (e.key === "Enter" && search.value.trim() && first) location.hash = first.dataset["tool"]!;
});
document.addEventListener("keydown", (e) => {
  const at = e.target as HTMLElement;
  if (e.key !== "/" || e.ctrlKey || e.altKey || e.metaKey || at.closest("input:not([type=checkbox], [type=range], [type=file]), textarea, select")) return;
  e.preventDefault();
  location.hash = HOME;
  show();
  search.focus();
});

const sections = [...document.querySelectorAll<HTMLElement>("main > section")];
let open = "";
function titlePage(): void {
  const card = cards.find((c) => c.dataset["tool"] === open);
  document.title = card ? `${nameOf(card)} · FrostKey` : siteTitle();
}
/** Shows the section that the address names, or the start page. */
function show(): void {
  const asked = location.hash.slice(1);
  const next = sections.some((s) => s.id === asked) ? asked : HOME;
  if (next === open) return;
  const before = open;
  open = next;
  for (const s of sections) s.hidden = s.id !== next;
  $("to-home").hidden = next === HOME;
  titlePage();
  if (!before) return; // the page has just been opened: leave the focus and the scrolling to the browser
  scrollTo(0, 0);
  // what was pressed is hidden now; without this the focus would fall back to the page
  const card = next === HOME ? cards.find((c) => c.dataset["tool"] === before) : undefined;
  (card && !card.hidden ? card.querySelector("a")! : $(next)).focus({ preventScroll: next !== HOME });
}
addEventListener("hashchange", show);
arrangeHome();
show();
