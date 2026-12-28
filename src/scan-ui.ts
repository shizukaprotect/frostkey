// The "Read a QR code" tool: from the camera, a picture file or the clipboard. Links are shown, never opened.
import { Camera, pixelsOf } from "./camera.ts";
import { guess } from "./convert.ts";
import { t } from "./i18n.ts";
import { readWifi } from "./qr.ts";
import { readQr } from "./qr-read.ts";
import { $, copy, copyRow, errText, fillTool, setStatus, TOOL_FIELDS } from "./ui.ts";

const button = $("scan-camera");
const out = $<HTMLTextAreaElement>("scan-out");
let run = 0; // a newer camera or picture makes older ones stop
const camera = new Camera($<HTMLVideoElement>("scan-video"), $("scan"), () => { button.textContent = t(camera.on ? "scanStop" : "scanStart"); });

function show(text: string): void {
  out.value = text;
  $("scan-result").hidden = !text;
  renderScan();
}
/** Writes everything but the text itself; also after a change of language. */
export function renderScan(): void {
  button.textContent = t(camera.on ? "scanStop" : "scanStart");
  const text = out.value;
  if (!text) return;
  const wifi = readWifi(text), kind = wifi ? "" : guess(text).kind;
  let link: URL | null = null;
  try { if (/^https?:\/\//i.test(text.trim())) link = new URL(text.trim()); } catch { /* no link after all */ }
  setStatus("scan-status", link ? t("scanLink", { host: link.hostname }) : t("scanRead"), true);
  $("scan-rows").replaceChildren(...(wifi ? [copyRow(t("scanWifiName"), wifi.name), ...(wifi.password ? [copyRow(t("scanWifiPassword"), wifi.password, true)] : [])] : []));
  const tool = $("scan-tool"), to = link ? "link" : kind;
  tool.hidden = !(to in TOOL_FIELDS);
  tool.dataset["to"] = to;
  tool.textContent = t(link ? "scanCheck" : "scanTool");
}
$("scan-tool").addEventListener("click", () => {
  const to = $("scan-tool").dataset["to"]!;
  fillTool(to, out.value);
  location.hash = to;
});
$("scan-copy").addEventListener("click", (e) => { void copy(out.value, e.currentTarget as HTMLElement); });

// ---------- pictures ----------
async function readFile(file: Blob): Promise<void> {
  camera.stop();
  const mine = ++run;
  show("");
  setStatus("scan-status", t("working"), true);
  try {
    let picture: ImageBitmap;
    try { picture = await createImageBitmap(file); } catch { throw new Error("this browser cannot open the picture"); }
    await new Promise((ok) => setTimeout(ok, 30)); // lets the status line appear
    const text = readQr(pixelsOf(picture, picture.width, picture.height, 2400));
    picture.close();
    if (mine !== run) return;
    if (text === null) throw new Error("no QR code found in the picture");
    show(text);
  } catch (e) {
    if (mine === run) setStatus("scan-status", errText(e), false);
  }
}
const field = $<HTMLInputElement>("scan-file");
field.addEventListener("change", () => { const file = field.files?.[0]; if (file) void readFile(file); });
document.addEventListener("paste", (e) => {
  if ($("scan").hidden) return;
  const file = [...e.clipboardData?.files ?? []].find((f) => f.type.startsWith("image/"));
  if (file) { e.preventDefault(); void readFile(file); }
});

// ---------- the camera ----------
button.addEventListener("click", async () => {
  $("scan-status").textContent = "";
  if (camera.on) { camera.stop(); return; }
  const mine = ++run;
  show("");
  field.value = "";
  setStatus("scan-status", t("scanAim"), true);
  try {
    const text = await camera.read();
    if (mine !== run) return;
    if (text === null) $("scan-status").textContent = "";
    else show(text);
  } catch (e) { if (mine === run) setStatus("scan-status", errText(e), false); }
});
