// The "Read a QR code" tool: from the camera, a picture file or the clipboard. Links are shown, never opened.
import { guess } from "./convert.ts";
import { t } from "./i18n.ts";
import { readWifi } from "./qr.ts";
import { readQr, type Pixels } from "./qr-read.ts";
import { $, copy, copyRow, errText, fillTool, setStatus, TOOL_FIELDS } from "./ui.ts";

const video = $<HTMLVideoElement>("scan-video");
const button = $("scan-camera");
const out = $<HTMLTextAreaElement>("scan-out");
let stream: MediaStream | null = null;
let run = 0; // a newer camera or picture makes older ones stop
const canvas = document.createElement("canvas");

export function pixelsOf(source: CanvasImageSource, width: number, height: number, most: number): Pixels {
  const scale = Math.min(1, most / Math.max(width, height));
  canvas.width = Math.max(1, Math.round(width * scale));
  canvas.height = Math.max(1, Math.round(height * scale));
  const pen = canvas.getContext("2d", { willReadFrequently: true })!;
  pen.drawImage(source, 0, 0, canvas.width, canvas.height);
  return pen.getImageData(0, 0, canvas.width, canvas.height);
}

function show(text: string): void {
  out.value = text;
  $("scan-result").hidden = !text;
  renderScan();
}
/** Writes everything but the text itself; also after a change of language. */
export function renderScan(): void {
  button.textContent = t(stream ? "scanStop" : "scanStart");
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
  stopCamera();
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
function stopCamera(): void {
  if (!stream) return;
  for (const track of stream.getTracks()) track.stop();
  stream = null;
  run++;
  video.srcObject = null;
  video.hidden = true;
  button.textContent = t("scanStart");
}
async function startCamera(): Promise<void> {
  const mine = ++run;
  show("");
  field.value = "";
  $("scan-status").textContent = "";
  try {
    let opened: MediaStream;
    try { opened = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment", width: { ideal: 1280 } } }); }
    catch { throw new Error("no camera, or the browser does not allow it"); }
    if (mine !== run || $("scan").hidden) { for (const track of opened.getTracks()) track.stop(); return; }
    stream = opened;
    video.srcObject = stream;
    video.hidden = false;
    button.textContent = t("scanStop");
    setStatus("scan-status", t("scanAim"), true);
    await video.play();
    while (stream === opened) {
      if (video.videoWidth) {
        const text = readQr(pixelsOf(video, video.videoWidth, video.videoHeight, 960), false);
        if (text !== null) { stopCamera(); show(text); return; }
      }
      await new Promise((ok) => setTimeout(ok, 120));
    }
  } catch (e) {
    stopCamera();
    setStatus("scan-status", errText(e), false);
  }
}
button.addEventListener("click", () => {
  if (stream) { stopCamera(); $("scan-status").textContent = ""; } else void startCamera();
});
// the camera never stays on where one cannot see it
addEventListener("hashchange", () => { if ($("scan").hidden) stopCamera(); });
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "hidden") stopCamera(); });
