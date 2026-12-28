import { test } from "node:test";
import { createServer } from "node:http";
import { chromium, firefox, webkit } from "playwright";
import { packSession, unpackSession } from "../../src/signal.ts";
test("diag", async () => {
  const s = createServer((_, r) => { r.writeHead(200, { "content-type": "text/html" }); r.end("<title>x</title>"); });
  await new Promise<void>((ok) => s.listen(0, ok));
  const base = `http://localhost:${(s.address() as { port: number }).port}/`, b = await { chromium, firefox, webkit }[(process.env["BROWSER"] ?? "chromium") as "firefox"].launch(), out: string[] = [];
  for (const [mode, delay] of [["raw", 0], ["packed", 0], ["packed", 15], ["late", 15], ["raw", 15]] as const) {
    const A = await (await b.newContext()).newPage(), B = await (await b.newContext()).newPage();
    await A.goto(base); await B.goto(base);
    const make = `const g = () => new Promise((r) => { if (pc.iceGatheringState === "complete") r(); pc.onicegatheringstatechange = () => pc.iceGatheringState === "complete" && r(); setTimeout(r, 3000); }); window.log = []; const t = performance.now(); pc.onconnectionstatechange = () => log.push("c:" + pc.connectionState + Math.round((performance.now() - t) / 1000)); pc.oniceconnectionstatechange = () => log.push("i:" + pc.iceConnectionState + Math.round((performance.now() - t) / 1000)); window.pc = pc;`;
    const offer = await A.evaluate(`(async () => { const pc = new RTCPeerConnection({ iceServers: [] }); ${make} pc.createDataChannel("f"); await pc.setLocalDescription(); await g(); return pc.localDescription.sdp; })()`) as string;
    if (mode === "raw" && !delay) out.push(offer.replace(/\r\n/g, " | "));
    const wire = (type: "offer" | "answer", sdp: string): string => mode === "raw" ? sdp : unpackSession(packSession({ type, sdp })).sdp;
    let o = wire("offer", offer);
    if (mode === "late") o = o.split("\r\n").filter((l) => !/candidate/.test(l)).join("\r\n");
    try {
      const answer = await B.evaluate(`(async (o) => { const pc = new RTCPeerConnection({ iceServers: [] }); ${make} await pc.setRemoteDescription({ type: "offer", sdp: o }); await pc.setLocalDescription(); await g(); return pc.localDescription.sdp; })(${JSON.stringify(o)})`) as string;
      if (mode === "raw" && !delay) out.push(answer.replace(/\r\n/g, " | "));
      await new Promise((ok) => setTimeout(ok, delay * 1000));
      await A.evaluate(`pc.setRemoteDescription({ type: "answer", sdp: ${JSON.stringify(wire("answer", answer))} })`);
      await new Promise((ok) => setTimeout(ok, 12000));
      out.push(`${mode} ${delay} A ${await A.evaluate("log.join()")} B ${await B.evaluate("log.join()")}`);
    } catch (e) { out.push(`${mode} ${delay} ERR ${(e as Error).message.slice(0, 300)}`); }
  }
  await b.close(); s.closeAllConnections(); s.close();
  throw new Error(`expected\n${out.map((l) => `Error: ${l}`).join("\n")}`);
});
