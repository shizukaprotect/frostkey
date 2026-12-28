// The "Send to a device" tool: two devices read each other's code, and files go from one to the other without a server.
import { Camera } from "./camera.ts";
import { t } from "./i18n.ts";
import { drawing } from "./qr-ui.ts";
import { qrCode } from "./qr.ts";
import { packSession, sessionCode, unpackSession } from "./signal.ts";
import { Receiver, Sender, type Channel } from "./transfer.ts";
import { $, announce, copy, download, errText, setStatus } from "./ui.ts";

type Step = "start" | "offer" | "answer" | "connected";
const field = $<HTMLTextAreaElement>("send-in"), list = $("send-list");
let step: Step = "start", peer: RTCPeerConnection | null = null, sender: Sender | null = null, code = "", run = 0;
const camera = new Camera($<HTMLVideoElement>("send-video"), $("send"), () => { $("send-camera").textContent = t(camera.on ? "scanStop" : "sendRead"); });

export function renderSend(): void {
  $("send-start").hidden = step !== "start";
  $("send-code").hidden = step !== "offer" && step !== "answer";
  $("send-enter").hidden = step !== "start" && step !== "offer";
  $("send-live").hidden = step !== "connected";
  $("send-stop").hidden = step === "start";
  $("send-camera").textContent = t(camera.on ? "scanStop" : "sendRead");
  $("send-step").textContent = step === "offer" ? t("sendStep1") : step === "answer" ? t("sendStep2") : "";
  $("send-qr").replaceChildren(...(step === "offer" || step === "answer" ? [drawing(qrCode(code, "L"), t("qrLabel"))] : []));
}
function to(next: Step): void { step = next; renderSend(); }
function reset(): void {
  run++;
  camera.stop();
  peer?.close();
  peer = null;
  sender = null;
  code = field.value = "";
  $("send-status").textContent = "";
  to("start");
}
function fail(e: unknown): void { reset(); setStatus("send-status", errText(e), false); }

function use(channel: RTCDataChannel): void {
  channel.binaryType = "arraybuffer";
  channel.bufferedAmountLowThreshold = 256 * 1024;
  const pipe: Channel = {
    send: (data) => { channel.send(data as string); },
    get bufferedAmount() { return channel.bufferedAmount; },
    drained: () => new Promise((ok, no) => {
      if (channel.readyState !== "open") { no(new Error("the connection was closed")); return; }
      channel.addEventListener("bufferedamountlow", () => ok(), { once: true });
      channel.addEventListener("close", () => no(new Error("the connection was closed")), { once: true });
    }),
  };
  const rows = new Map<number, HTMLElement>(), receiver = new Receiver((what) => {
    if (what.kind === "text") {
      const item = row(t("sendGotText"), what.text);
      item.append(button(t("copy"), (el) => { void copy(what.text, el); }));
      announce(() => t("sendGotText"));
    } else if (what.kind === "start") rows.set(what.id, row(what.name, t("sendComing")));
    else {
      const item = rows.get(what.id)!, line = item.querySelector("p")!;
      if (what.kind === "progress") line.textContent = `${t("sendComing")} ${Math.round(what.done * 100)}%`;
      if (what.kind === "broken") { line.textContent = t("sendBroken"); line.className = "status err"; }
      if (what.kind === "file") {
        line.textContent = t("sendGot");
        item.append(button(t("photoSave"), () => download(what.blob, what.name)));
        announce(() => `${what.name}: ${t("sendGot")}`);
      }
    }
  });
  channel.onmessage = (e) => receiver.take(e.data as string | ArrayBuffer);
  channel.onclose = () => { receiver.stop(); if (step === "connected") { const kept = [...list.children]; reset(); list.replaceChildren(...kept); setStatus("send-status", t("sendClosed"), true); } };
  const ready = (): void => { sender = new Sender(pipe); field.value = ""; list.replaceChildren(); $("send-status").textContent = ""; to("connected"); announce(() => t("sendConnected")); };
  if (channel.readyState === "open") ready(); else channel.onopen = ready;
}
const button = (label: string, press: (el: HTMLElement) => void): HTMLButtonElement => { const b = Object.assign(document.createElement("button"), { type: "button", className: "ghost", textContent: label }); b.addEventListener("click", () => press(b)); return b; };
function row(name: string, about: string): HTMLElement {
  const item = document.createElement("li");
  item.append(Object.assign(document.createElement("b"), { textContent: name, translate: false }), Object.assign(document.createElement("p"), { className: "hint", textContent: about }));
  list.prepend(item);
  return item;
}

function connect(): RTCPeerConnection {
  if (typeof RTCPeerConnection === "undefined") throw new Error("this browser cannot connect directly");
  const p = new RTCPeerConnection({ iceServers: [] }); // no server, so nobody learns that these two devices talk
  peer = p;
  p.onconnectionstatechange = () => { if (peer === p && p.connectionState === "failed") fail(new Error("the devices do not reach each other")); };
  return p;
}
/**
 * Firefox gives up five seconds after its last news of the other device, which has not even read the answer by then.
 * An address from the range for documentation (RFC 5737), where nothing lives, counts as news and keeps it waiting.
 */
function keepWaiting(p: RTCPeerConnection): void {
  let n = 0;
  const timer = setInterval(() => {
    if (++n > 300 || p.connectionState === "connected" || p.connectionState === "closed" || p.connectionState === "failed") { clearInterval(timer); return; }
    p.addIceCandidate({ candidate: `candidate:${100 + n} 1 udp ${1000 + n} 192.0.2.1 ${10_000 + n} typ host`, sdpMid: "0" }).catch(() => { /* it was only a reminder */ });
  }, 2000);
}
/** The own half of the handshake, once the browser has found the addresses of this device. */
async function describe(p: RTCPeerConnection): Promise<string> {
  await p.setLocalDescription();
  if (p.iceGatheringState !== "complete") await new Promise<void>((ok) => { p.addEventListener("icegatheringstatechange", () => { if (p.iceGatheringState === "complete") ok(); }); setTimeout(ok, 3000); });
  const { type, sdp } = p.localDescription!;
  return packSession({ type: type as "offer", sdp });
}
$("send-new").addEventListener("click", async () => {
  reset();
  const mine = run;
  setStatus("send-status", t("working"), true);
  try {
    const p = connect();
    use(p.createDataChannel("files"));
    const own = await describe(p);
    if (mine !== run) return;
    // a link, so that the camera app of a phone opens FrostKey by itself; what follows # is not sent to the website
    code = `${location.origin}${location.pathname}#send=${own}`;
    $("send-status").textContent = "";
    to("offer");
  } catch (e) { if (mine === run) fail(e); }
});
/** The code of the other device: the first half, which gets an answer, or the second. */
export async function enter(text: string): Promise<void> {
  const mine = run;
  try {
    const session = unpackSession(text);
    if (session.type === "answer") {
      if (step !== "offer" || !peer) throw new Error("this is the second code; start on the other device");
      setStatus("send-status", t("sendConnecting"), true);
      await peer.setRemoteDescription(session);
      return;
    }
    reset();
    const again = run, p = connect();
    p.ondatachannel = (e) => use(e.channel);
    setStatus("send-status", t("working"), true);
    await p.setRemoteDescription(session);
    keepWaiting(p);
    const own = await describe(p);
    if (again !== run) return;
    code = own;
    $("send-status").textContent = "";
    to("answer");
  } catch (e) {
    if (mine !== run && !peer) return;
    if (step === "offer") setStatus("send-status", errText(e), false); // the shown code is still good
    else fail(e);
  }
}
$("send-camera").addEventListener("click", async () => {
  if (camera.on) { camera.stop(); return; }
  try { const text = await camera.read((s) => sessionCode(s) !== null); if (text) await enter(text); }
  catch (e) { setStatus("send-status", errText(e), false); }
});
field.addEventListener("input", () => { if (sessionCode(field.value)) void enter(field.value); else if (field.value.trim().length > 20) setStatus("send-status", t("sendNoCode"), false); });
$("send-copy").addEventListener("click", (e) => { void copy(code, e.currentTarget as HTMLElement); });
$("send-stop").addEventListener("click", reset);

function sendFiles(files: Iterable<File>): void {
  for (const file of files) {
    const item = row(file.name, t("sendGoing")), line = item.querySelector("p")!;
    sender?.file(file, (done) => { line.textContent = done === 1 ? t("sendSent") : `${t("sendGoing")} ${Math.round(done * 100)}%`; })
      .catch((e: unknown) => { line.textContent = errText(e instanceof DOMException ? new Error("the connection was closed") : e); line.className = "status err"; });
  }
}
const pick = $<HTMLInputElement>("send-file"), text = $<HTMLTextAreaElement>("send-text");
pick.addEventListener("change", () => { sendFiles([...pick.files ?? []]); pick.value = ""; });
$("send-text-btn").addEventListener("click", () => {
  if (!text.value || !sender) return;
  const value = text.value;
  text.value = "";
  void sender.text(value).then(() => row(t("sendSent"), value.slice(0, 200))).catch(() => {});
});
addEventListener("pagehide", () => peer?.close());

// opened through the code of the other device
const asked = /^#send=(FKS1\.[A-Za-z0-9_-]+)$/.exec(location.hash);
if (asked) { history.replaceState(null, "", "#send"); dispatchEvent(new Event("hashchange")); void enter(asked[1]!); }
addEventListener("hashchange", () => {
  const later = /^#send=(FKS1\.[A-Za-z0-9_-]+)$/.exec(location.hash);
  if (later) { location.replace("#send"); void enter(later[1]!); }
});
