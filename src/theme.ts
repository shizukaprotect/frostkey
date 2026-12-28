// Light or dark: as the system says, until the button is used.
import { $ } from "./ui.ts";

const KEY = "frostkey.theme";
const light = matchMedia("(prefers-color-scheme: light)");
const root = document.documentElement;
function saved(): string | null {
  try { return localStorage.getItem(KEY); } catch { return null; }
}
function apply(): void {
  const wish = saved();
  root.dataset["theme"] = wish === "light" || wish === "dark" ? wish : light.matches ? "light" : "dark";
  document.querySelector('meta[name="theme-color"]')!.setAttribute("content", getComputedStyle(root).getPropertyValue("--bg").trim());
}
light.addEventListener("change", apply);
$("theme").addEventListener("click", () => {
  const next = root.dataset["theme"] === "light" ? "dark" : "light";
  try { localStorage.setItem(KEY, next); } catch { /* storage blocked: only until the page is closed */ }
  apply();
  root.dataset["theme"] = next;
});
apply();
