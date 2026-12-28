// The "QR code" tool, and printing: one page per code, for example for the parts of a split key.
import { t } from "./i18n.ts";
import { qrCode, qrPath, wifiText, type Level, type QrCode } from "./qr.ts";
import { $, download, errText, fieldError, setStatus } from "./ui.ts";

const SVG = "http://www.w3.org/2000/svg";
const BORDER = 4; // light modules around the code, as the standard asks
const kind = $<HTMLSelectElement>("qr-kind");
const level = $<HTMLSelectElement>("qr-level");
const text = $<HTMLTextAreaElement>("qr-in");
const network = $<HTMLInputElement>("qr-wifi-name");
const password = $<HTMLInputElement>("qr-wifi-pw");
const hiddenNetwork = $<HTMLInputElement>("qr-wifi-hidden");
let code: QrCode | null = null;

export function drawing(qr: QrCode, label: string): SVGSVGElement {
  const svg = document.createElementNS(SVG, "svg"), size = qr.size + 2 * BORDER;
  svg.setAttribute("viewBox", `${-BORDER} ${-BORDER} ${size} ${size}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  svg.setAttribute("shape-rendering", "crispEdges");
  const paper = document.createElementNS(SVG, "path"), dark = document.createElementNS(SVG, "path");
  paper.setAttribute("d", `M${-BORDER} ${-BORDER}h${size}v${size}h${-size}z`);
  paper.setAttribute("fill", "#fff");
  dark.setAttribute("d", qrPath(qr));
  dark.setAttribute("fill", "#000");
  svg.append(paper, dark);
  return svg;
}
const wanted = (): string => (kind.value === "text" ? text.value : network.value ? wifiText(network.value, password.value, hiddenNetwork.checked) : "");

export function renderQr(): void {
  const wifi = kind.value === "wifi", content = wanted();
  $("qr-text-field").hidden = wifi;
  $("qr-wifi").hidden = !wifi;
  fieldError("qr-in", null);
  code = null;
  $("qr-out").replaceChildren();
  $("qr-status").textContent = "";
  if (content) {
    try {
      code = qrCode(content, level.value as Level);
      $("qr-out").append(drawing(code, t("qrLabel")));
      // small modules are hard to scan from paper or an old phone
      setStatus("qr-status", t(code.version > 25 ? "qrDense" : "qrReady", { size: code.size }), code.version <= 25);
    } catch (e) {
      setStatus("qr-status", errText(e), false);
      if (!wifi) fieldError("qr-in", "qr-status");
    }
  }
  $("qr-save").hidden = !code;
}
/** Opens the tool with a text, from another tool. */
export function showQr(content: string): void {
  kind.value = "text";
  text.value = content;
  renderQr();
  location.hash = "qr";
}
for (const el of [text, network, password]) el.addEventListener("input", renderQr);
for (const el of [kind, level, hiddenNetwork]) el.addEventListener("change", renderQr);

$("qr-svg").addEventListener("click", () => {
  if (code) download(new Blob([new XMLSerializer().serializeToString(drawing(code, "QR"))], { type: "image/svg+xml" }), "frostkey-qr.svg");
});
$("qr-png").addEventListener("click", () => {
  if (!code) return;
  const scale = Math.max(4, Math.round(1024 / (code.size + 2 * BORDER)));
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = (code.size + 2 * BORDER) * scale;
  const pen = canvas.getContext("2d")!;
  pen.fillStyle = "#fff";
  pen.fillRect(0, 0, canvas.width, canvas.height);
  pen.fillStyle = "#000";
  code.modules.forEach((row, y) => row.forEach((dark, x) => { if (dark) pen.fillRect((x + BORDER) * scale, (y + BORDER) * scale, scale, scale); }));
  canvas.toBlob((blob) => { if (blob) download(blob, "frostkey-qr.png"); }, "image/png");
});

export interface Sheet { title: string; note?: string; content: string; text?: string }
/** Prints one page per sheet. The pages exist only while the browser prints them. */
export function printSheets(sheets: Sheet[]): void {
  const area = $("print");
  area.replaceChildren(...sheets.map(({ title, note, content, text: below }) => {
    const page = document.createElement("section");
    page.append(Object.assign(document.createElement("h2"), { textContent: title }));
    if (note) page.append(Object.assign(document.createElement("p"), { textContent: note }));
    page.append(drawing(qrCode(content), title));
    if (below) page.append(Object.assign(document.createElement("p"), { className: "mono", textContent: below, translate: false }));
    return page;
  }));
  addEventListener("afterprint", () => area.replaceChildren(), { once: true });
  window.print();
}
$("qr-print").addEventListener("click", () => {
  if (code) printSheets([{ title: kind.value === "wifi" ? `Wi-Fi: ${network.value}` : "FrostKey", content: wanted() }]);
});
