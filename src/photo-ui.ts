// The "Clean photos" tool. The photos stay in the browser; each cleaned one is saved with its own button.
import { t } from "./i18n.ts";
import { cleanImage, type Found, type ImageKind } from "./strip.ts";
import { $, download, errText, setStatus } from "./ui.ts";

const field = $<HTMLInputElement>("photo-in");
const MAX_SIZE = 200 * 1024 * 1024;
const TYPES: Record<ImageKind, string> = { jpg: "image/jpeg", png: "image/png", webp: "image/webp", gif: "image/gif" };
const ORDER: Found[] = ["place", "date", "device", "attached", "other"];
type Result = { name: string } & ({ blob: Blob; kind: ImageKind; found: Set<Found> } | { error: Error });
let results: Result[] = [];

export function renderPhotos(): void {
  $("photo-out").replaceChildren(...results.map((r, i) => {
    const item = document.createElement("li");
    item.append(Object.assign(document.createElement("b"), { textContent: r.name }));
    const line = Object.assign(document.createElement("p"), { className: "hint" });
    item.append(line);
    if ("error" in r) {
      line.textContent = errText(r.error);
      line.className = "status err";
      return item;
    }
    line.textContent = r.found.size ? t("photoGone", { list: ORDER.filter((f) => r.found.has(f)).map((f) => t(`photo.${f}`)).join(", ") }) : t("photoClean");
    const button = Object.assign(document.createElement("button"), { type: "button", className: "ghost", textContent: t("photoSave") });
    button.setAttribute("aria-label", `${t("photoSave")}: ${r.name}`);
    button.addEventListener("click", () => download(r.blob, `${t("photoName")}-${i + 1}.${r.kind}`));
    item.append(button);
    return item;
  }));
  const good = results.filter((r) => "blob" in r).length;
  if (results.length) setStatus("photo-status", t("photoDone", { n: good, all: results.length }), good === results.length);
}
let run = 0;
field.addEventListener("change", async () => {
  const mine = ++run, next: Result[] = [];
  results = [];
  renderPhotos();
  setStatus("photo-status", t("working"), true);
  for (const file of field.files ?? []) {
    try {
      if (file.size > MAX_SIZE) throw new Error("images can have up to 200 MB");
      const { kind, data, found } = cleanImage(new Uint8Array(await file.arrayBuffer()));
      next.push({ name: file.name, blob: new Blob([data], { type: TYPES[kind] }), kind, found });
    } catch (e) { next.push({ name: file.name, error: e as Error }); }
    if (mine !== run) return; // others were picked meanwhile
  }
  results = next;
  if (!next.length) $("photo-status").textContent = "";
  renderPhotos();
});
