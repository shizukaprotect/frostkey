// The box on the start page: takes any file or text, says what is in it and offers the tool for it.
import { isPrivateKey, plainText, recognise, type Kind } from "./any.ts";
import { readCertificates } from "./cert.ts";
import { guess } from "./convert.ts";
import { inspectDocument } from "./doc.ts";
import { findingText } from "./doc-ui.ts";
import { t } from "./i18n.ts";
import { inspectLink, linksIn } from "./link.ts";
import { readQr } from "./qr-read.ts";
import { pixelsOf } from "./scan-ui.ts";
import { cleanImage } from "./strip.ts";
import { $, announce, errText, fillTool, giveFile, TOOL_FIELDS } from "./ui.ts";

const field = $<HTMLTextAreaElement>("any-in"), pick = $<HTMLInputElement>("any-file"), box = $("any"), out = $("any-out");
interface Line { text: string; bad: boolean }
interface Action { tool: string; file?: File; text?: string; label?: string }
interface Card { name: string; kind: string; lines: Line[]; actions: Action[] }
let run = 0;
let cards: Card[] = [];
let last: { files: File[]; text: string } = { files: [], text: "" };

/** Links with their warnings, the worst first. */
function linkLines(links: string[]): Line[] {
  return links.flatMap((link): Line[] => {
    try {
      const r = inspectLink(link), bad = r.findings.filter((f) => f.bad);
      if (!bad.length) return [{ text: `${r.host}: ${t("linkNothing")}`, bad: false }];
      return bad.map((f) => ({ text: `${r.host || link.slice(0, 60)}: ${t(`link.${f.code}`, { name: f.name ?? "", owner: r.owner })}`, bad: true }));
    } catch { return []; }
  }).sort((a, b) => Number(b.bad) - Number(a.bad));
}
async function leakLine(text: string, name: string): Promise<Line | null> {
  const { findLeaks } = await import("./leak.ts");
  const found = await findLeaks(text, name, async () => { await new Promise((ok) => setTimeout(ok, 0)); });
  return found.length ? { text: t("anyLeaks", { n: found.length }), bad: true } : null;
}

async function lookAtFile(file: File): Promise<Card> {
  const lines: Line[] = [], actions: Action[] = [], more: Action[] = [{ tool: "encrypt", file }, { tool: "hash", file }];
  let kind: Kind = "other";
  try {
    const whole = file.size <= 150 * 1024 * 1024, b = new Uint8Array(await (whole ? file : file.slice(0, 4096)).arrayBuffer());
    kind = recognise(b, file.name);
    if (kind === "image" || kind === "picture") {
      if (kind === "image") {
        const { found } = cleanImage(b);
        lines.push(found.size ? { text: t("anyInside", { list: (["place", "date", "device", "attached", "other"] as const).filter((f) => found.has(f)).map((f) => t(`photo.${f}`)).join(", ") }), bad: found.has("place") } : { text: t("photoClean"), bad: false });
        actions.push({ tool: "photo", file });
      }
      const picture = await createImageBitmap(file).catch(() => null);
      const text = picture && readQr(pixelsOf(picture, picture.width, picture.height, 1600));
      picture?.close();
      if (text) {
        lines.push({ text: t("anyQr", { text: text.slice(0, 200) }), bad: false }, ...linkLines(/^https?:/i.test(text) ? [text] : []));
        actions.push({ tool: "scan", file });
      }
      if (!lines.length) lines.push({ text: t("anyNothing"), bad: false });
    } else if (kind === "document") {
      const r = await inspectDocument(b), bad = r.findings.filter((f) => f.bad), author = r.about.find((a) => a.key === "author");
      for (const f of [...bad, ...r.findings.filter((x) => !x.bad)].slice(0, 5)) lines.push({ text: findingText(f), bad: f.bad });
      if (author) lines.push({ text: `${t("docAbout.author")}: ${String(author.value)}`, bad: false });
      lines.push(...linkLines(r.links.slice(0, 30)).filter((l) => l.bad).slice(0, 3));
      if (!lines.length) lines.push({ text: t("anyNothing"), bad: false });
      actions.push({ tool: "doc", file });
    } else if (kind === "vault") actions.push({ tool: "vault", file });
    else if (kind === "locked") { actions.push({ tool: "encrypt", file }); more.shift(); }
    else if (kind === "certificate") {
      const all = await readCertificates(b);
      for (const c of all.slice(0, 5)) {
        const name = c.subject.find(([k]) => k === "CN")?.[1] ?? c.subject[0]?.[1] ?? "?";
        lines.push(...(c.problems.length ? c.problems.map((p) => ({ text: `${name}: ${t(`cert.${p.code}`, { host: "" })}`, bad: p.bad })) : [{ text: `${name}: ${t("anyFine")}`, bad: false }]));
      }
      actions.push({ tool: "cert", file });
    } else if (kind === "signature") actions.push({ tool: "sign", file });
    else if (kind === "private-key") { lines.push({ text: t("anySecretKey"), bad: true }); more.pop(); }
    else if (kind === "program") lines.push({ text: t("anyProgram"), bad: true });
    else if (kind === "text") {
      const text = plainText(b) ?? "", leak = await leakLine(text, file.name), links = linkLines(linksIn(text.slice(0, 100_000))).filter((l) => l.bad).slice(0, 3);
      if (leak) lines.push(leak);
      lines.push(...links);
      if (!lines.length) lines.push({ text: t("anyNothing"), bad: false });
      actions.push({ tool: "leak", file });
    }
  } catch (e) { lines.push({ text: errText(e instanceof RangeError ? new Error("the document is damaged") : e), bad: true }); }
  return { name: file.name, kind: t(`any.${kind}`), lines, actions: [...actions, ...more] };
}

async function lookAtText(text: string): Promise<Card> {
  const links = linksIn(text), r = guess(text), lines: Line[] = [], actions: Action[] = [];
  const add = (tool: string): void => { if (!actions.some((a) => a.tool === tool)) actions.push({ tool, text }); };
  let kind = t("any.text");
  if (isPrivateKey(text)) return { name: "", kind: t("any.private-key"), lines: [{ text: t("anySecretKey"), bad: true }], actions: [] };
  if (r.kind in TOOL_FIELDS) { kind = t(`conv.${r.kind}`); add(r.kind); }
  else if (r.kind !== "text") { kind = t(`conv.${r.kind}`, { version: r.detail ?? "" }); add("convert"); }
  const single = !/\s/.test(text.trim());
  const shown = r.kind === "text" && (!single || /^(https?:\/\/|www\.)|^[\w.-]+\.[a-z]{2,}(\/|$)|^(javascript|data|vbscript|file|intent):/i.test(text.trim())) ? linkLines(links) : [];
  if (shown.length) { lines.push(...shown.slice(0, 6)); add("link"); }
  const leak = r.kind in TOOL_FIELDS || shown.length && single ? null : await leakLine(text, "");
  if (leak) { lines.push(leak); add("leak"); }
  if (!actions.length) { add("convert"); actions.push({ tool: "qr", text }, { tool: "hash", text }); }
  return { name: "", kind, lines, actions };
}

const nameOfTool = (tool: string): string => document.querySelector(`#home [data-tool="${tool}"] b`)?.textContent ?? tool;
function draw(): void {
  out.replaceChildren(...cards.map((c) => {
    const item = document.createElement("li"), title = document.createElement("p"), notes = Object.assign(document.createElement("ul"), { className: "notes" }), row = Object.assign(document.createElement("div"), { className: "choice" });
    title.className = "any-name";
    if (c.name) title.append(Object.assign(document.createElement("b"), { textContent: c.name, translate: false }), " ");
    title.append(Object.assign(document.createElement("span"), { textContent: c.kind }));
    notes.append(...c.lines.map((l) => Object.assign(document.createElement("li"), { className: l.bad ? "bad" : "fine", textContent: l.text })));
    row.append(...c.actions.map((a, i) => {
      const b = Object.assign(document.createElement("button"), { type: "button", className: i ? "ghost" : "", textContent: nameOfTool(a.tool) });
      b.addEventListener("click", () => {
        if (a.file) giveFile(a.tool, a.file); else fillTool(a.tool, a.text ?? "");
        location.hash = a.tool;
      });
      return b;
    }));
    item.append(title, notes, row);
    return item;
  }));
}
/** Looks at everything given and shows a card for each. */
export async function receive(files: File[], text = ""): Promise<void> {
  const mine = ++run;
  last = { files, text };
  cards = [];
  draw();
  if (!files.length && !text.trim()) { $("any-status").textContent = ""; return; }
  $("any-status").textContent = t("working");
  await new Promise((ok) => setTimeout(ok, 20));
  for (const file of files.slice(0, 20)) {
    const card = await lookAtFile(file);
    if (mine !== run) return;
    cards.push(card);
    draw();
  }
  if (text.trim()) {
    const card = await lookAtText(text.slice(0, 200_000));
    if (mine !== run) return;
    cards.push(card);
    draw();
  }
  $("any-status").textContent = files.length > 20 ? t("anyMany") : "";
  announce(() => cards.map((c) => [c.name, c.kind, ...c.lines.map((l) => l.text)].filter(Boolean).join(". ")).join(". ").slice(0, 400));
}
/** After a change of language. */
export function renderAny(): void { if (last.files.length || last.text) void receive(last.files, last.text); }

let timer: ReturnType<typeof setTimeout> | undefined;
field.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { void receive([], field.value); }, field.value ? 250 : 0); });
pick.addEventListener("change", () => { const files = [...pick.files ?? []]; pick.value = ""; field.value = ""; void receive(files); });
const onHome = (): boolean => !$("home").hidden;
document.addEventListener("paste", (e) => {
  const files = [...e.clipboardData?.files ?? []];
  if (!onHome() || !files.length) return;
  e.preventDefault();
  field.value = "";
  void receive(files);
});
// the whole start page takes files, not only the box; elsewhere a file that misses its field must not open in the page
document.addEventListener("dragover", (e) => {
  if (!e.dataTransfer?.types.includes("Files") || !onHome()) return;
  e.preventDefault();
  box.classList.add("over");
});
document.addEventListener("dragleave", (e) => { if (!e.relatedTarget) box.classList.remove("over"); });
document.addEventListener("drop", (e) => {
  box.classList.remove("over");
  const files = [...e.dataTransfer?.files ?? []];
  if (!onHome() || !files.length) return;
  e.preventDefault();
  field.value = "";
  void receive(files);
});

// ---------- shared from another app (Android, when FrostKey is installed) ----------
const shared = /^#shared=([0-9a-f]{32})$/.exec(location.hash);
if (shared) {
  history.replaceState(null, "", location.pathname);
  const worker = navigator.serviceWorker?.controller, channel = new MessageChannel(), lost = setTimeout(() => { $("any-status").textContent = t("anyLost"); }, 5000);
  channel.port1.onmessage = (e: MessageEvent<{ files: File[]; text: string } | null>) => {
    clearTimeout(lost);
    if (!e.data) { $("any-status").textContent = t("anyLost"); return; }
    field.value = e.data.text;
    void receive(e.data.files, e.data.text);
  };
  worker?.postMessage({ type: "shared", id: shared[1] }, [channel.port2]);
}
