// Files and texts over a direct connection. Text messages announce what the binary ones after them are.
//   {"t":"file","id":1,"name":"a.jpg","type":"image/jpeg","size":123}  <pieces>  {"t":"end","id":1}  |  {"t":"text","text":"..."}
export interface Channel {
  send(data: string | ArrayBuffer): void;
  readonly bufferedAmount: number;
  /** Resolves when little is waiting to be sent; rejects when the connection is gone. */
  drained(): Promise<void>;
}
export type Incoming =
  | { kind: "text"; text: string }
  | { kind: "start"; id: number; name: string; size: number }
  | { kind: "progress"; id: number; done: number }
  | { kind: "file"; id: number; name: string; blob: Blob }
  | { kind: "broken"; id: number };

const PIECE = 16 * 1024, WAITING = 1024 * 1024, GATHER = 4 * 1024 * 1024;
export const MAX_FILE = 2 * 1024 * 1024 * 1024;
const MAX_TEXT = 100_000;

export class Sender {
  private queue: Promise<unknown> = Promise.resolve();
  private id = 0;
  private readonly channel: Channel;
  constructor(channel: Channel) { this.channel = channel; }
  text(text: string): Promise<void> {
    return this.next(async () => { for (let i = 0; i < text.length; i += 10_000) this.channel.send(JSON.stringify({ t: "text", text: text.slice(i, i + 10_000), more: i + 10_000 < text.length })); });
  }
  file(file: File, progress: (done: number) => void): Promise<void> {
    if (file.size > MAX_FILE) return Promise.reject(new Error("files can have up to 2 GB"));
    return this.next(async () => {
      const id = ++this.id;
      this.channel.send(JSON.stringify({ t: "file", id, name: file.name.slice(0, 255), type: file.type.slice(0, 100), size: file.size }));
      for (let at = 0; at < file.size; at += GATHER) {
        const part = await file.slice(at, at + GATHER).arrayBuffer();
        for (let i = 0; i < part.byteLength; i += PIECE) {
          if (this.channel.bufferedAmount > WAITING) await this.channel.drained();
          this.channel.send(part.slice(i, i + PIECE));
        }
        progress(Math.min(1, (at + part.byteLength) / file.size));
      }
      this.channel.send(JSON.stringify({ t: "end", id }));
      progress(1);
    });
  }
  /** One after another: pieces of two files must not mix. */
  private next(work: () => Promise<void>): Promise<void> {
    const run = this.queue.then(work);
    this.queue = run.catch(() => {});
    return run;
  }
}

/** Puts messages together again. Anything out of order ends the file, since only the other device can be at fault. */
export class Receiver {
  private open: { id: number; name: string; type: string; size: number; done: number; blobs: Blob[]; parts: ArrayBuffer[]; held: number } | null = null;
  private text = "";
  private readonly tell: (what: Incoming) => void;
  constructor(tell: (what: Incoming) => void) { this.tell = tell; }
  take(data: string | ArrayBuffer): void {
    const f = this.open;
    if (typeof data !== "string") {
      if (!f) return;
      if (f.done + data.byteLength > f.size) { this.stop(); return; }
      f.parts.push(data);
      f.done += data.byteLength;
      f.held += data.byteLength;
      // blobs can live on the disk; pieces in an array cannot
      if (f.held >= GATHER) { f.blobs.push(new Blob(f.parts)); f.parts = []; f.held = 0; this.tell({ kind: "progress", id: f.id, done: f.done / f.size }); }
      return;
    }
    let m: Record<string, unknown>;
    try { m = JSON.parse(data) as Record<string, unknown>; } catch { return; }
    if (m?.["t"] === "text" && typeof m["text"] === "string") {
      this.text = (this.text + m["text"]).slice(0, MAX_TEXT);
      if (!m["more"]) { this.tell({ kind: "text", text: this.text }); this.text = ""; }
    } else if (m?.["t"] === "file") {
      this.stop();
      const { id, name, type, size } = m;
      if (typeof id !== "number" || typeof name !== "string" || typeof size !== "number" || !Number.isSafeInteger(size) || size < 0 || size > MAX_FILE) return;
      this.open = { id, name: safeName(name), type: typeof type === "string" ? type : "", size, done: 0, blobs: [], parts: [], held: 0 };
      this.tell({ kind: "start", id, name: this.open.name, size });
    } else if (m?.["t"] === "end" && f && m["id"] === f.id) {
      if (f.done !== f.size) { this.stop(); return; }
      this.open = null;
      // never a type that the browser would run or show as a page
      this.tell({ kind: "file", id: f.id, name: f.name, blob: new Blob([...f.blobs, ...f.parts], { type: /^(image\/(png|jpeg|gif|webp)|application\/pdf|video\/|audio\/)/.test(f.type) ? f.type : "application/octet-stream" }) });
    }
  }
  /** The connection ended, or the file makes no sense. */
  stop(): void { if (this.open) { const { id } = this.open; this.open = null; this.tell({ kind: "broken", id }); } }
}
/** A name without folders and without characters that hide its ending. */
export const safeName = (name: string): string =>
  name.replace(/^.*[\\/]/, "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff:*?"<>|]/g, "_").replace(/^\.+/, "_").slice(-200) || "file";
