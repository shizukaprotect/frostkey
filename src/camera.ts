// The camera as a QR reader, for the tools that need one. It is off as soon as a code was read, the tool is left or
// the page goes to the background.
import { readQr, type Pixels } from "./qr-read.ts";

const canvas = document.createElement("canvas");
export function pixelsOf(source: CanvasImageSource, width: number, height: number, most: number): Pixels {
  const scale = Math.min(1, most / Math.max(width, height));
  canvas.width = Math.max(1, Math.round(width * scale));
  canvas.height = Math.max(1, Math.round(height * scale));
  const pen = canvas.getContext("2d", { willReadFrequently: true })!;
  pen.drawImage(source, 0, 0, canvas.width, canvas.height);
  return pen.getImageData(0, 0, canvas.width, canvas.height);
}

export class Camera {
  private stream: MediaStream | null = null;
  private run = 0;
  private readonly video: HTMLVideoElement;
  private readonly section: HTMLElement;
  private readonly changed: () => void;
  constructor(video: HTMLVideoElement, section: HTMLElement, changed: () => void) {
    this.video = video;
    this.section = section;
    this.changed = changed;
    addEventListener("hashchange", () => { if (section.hidden) this.stop(); });
    document.addEventListener("visibilitychange", () => { if (document.visibilityState === "hidden") this.stop(); });
  }
  get on(): boolean { return this.stream !== null; }
  stop(): void {
    this.run++;
    if (!this.stream) return;
    for (const track of this.stream.getTracks()) track.stop();
    this.stream = null;
    this.video.srcObject = null;
    this.video.hidden = true;
    this.changed();
  }
  /** Resolves with the first code for which `wanted` is true, or null when stopped. */
  async read(wanted: (text: string) => boolean = () => true): Promise<string | null> {
    this.stop();
    const mine = ++this.run;
    let opened: MediaStream;
    try { opened = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment", width: { ideal: 1280 } } }); }
    catch { throw new Error("no camera, or the browser does not allow it"); }
    if (mine !== this.run || this.section.hidden) { for (const track of opened.getTracks()) track.stop(); return null; }
    this.stream = opened;
    this.video.srcObject = opened;
    this.video.hidden = false;
    this.changed();
    try {
      await this.video.play();
      while (this.stream === opened) {
        if (this.video.videoWidth) {
          const text = readQr(pixelsOf(this.video, this.video.videoWidth, this.video.videoHeight, 960), false);
          if (text !== null && wanted(text)) { this.stop(); return text; }
        }
        await new Promise((ok) => setTimeout(ok, 120));
      }
    } catch (e) { if (this.stream === opened) { this.stop(); throw e; } }
    return null;
  }
}
