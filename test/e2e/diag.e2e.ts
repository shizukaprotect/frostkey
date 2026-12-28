import { test } from "node:test";
import { createServer } from "node:http";
import { chromium, firefox, webkit } from "playwright";
import { packSession, unpackSession } from "../../src/signal.ts";
test("diag", async () => {
  const s = createServer((_, r) => { r.writeHead(200, { "content-type": "text/html" }); r.end("<title>x</title>"); });
  await new Promise<void>((ok) => s.listen(0, ok));
  const base = `http://localhost:${(s.address() as { port: number }).port}/`, b = await { chromium, firefox, webkit }[(process.env["BROWSER"] ?? "chromium") as "firefox"].launch(), out: string[] = [];
  for (const [mode, delay] of [["feed-net", 25], ["feed-own", 25], ["feed-late", 25], ["feed-mdns", 25]] as const) {
    const A = await (await b.newContext()).newPage(), B = await (await b.newContext()).newPage();
    await A.goto(base); await B.goto(base);
    const make = `const g = () => new Promise((r) => { if (pc.iceGatheringState === "complete") r(); pc.onicegatheringstatechange = () => pc.iceGatheringState === "complete" && r(); setTimeout(r, 3000); }); window.log = []; const t = performance.now(); pc.onconnectionstatechange = () => log.push("c:" + pc.connectionState + Math.round((performance.now() - t) / 1000)); pc.oniceconnectionstatechange = () => log.push("i:" + pc.iceConnectionState + Math.round((performance.now() - t) / 1000)); window.pc = pc;`;
    const offer = await A.evaluate(`(async () => { const pc = new RTCPeerConnection({ iceServers: [] }); ${make} pc.createDataChannel("f"); await pc.setLocalDescription(); await g(); return pc.localDescription.sdp; })()`) as string;
    if (false) out.push(offer.replace(/\r\n/g, " | "));
    const wire = (type: "offer" | "answer", sdp: string): string => unpackSession(packSession({ type, sdp })).sdp;
    let o = wire("offer", offer);
    if (mode === "feed-late") o = o.split("\r\n").filter((l) => !/candidate/.test(l)).join("\r\n");
    try {
      const answer = await B.evaluate(`(async (o) => { const pc = new RTCPeerConnection({ iceServers: [] }); ${make} await pc.setRemoteDescription({ type: "offer", sdp: o }); await pc.setLocalDescription(); await g(); return pc.localDescription.sdp; })(${JSON.stringify(o)})`) as string;
      if (false) out.push(answer.replace(/\r\n/g, " | "));
      await B.evaluate(`(() => { let n = 0; const own = ${JSON.stringify(/udp \d+ (\S+) (\d+) typ/i.exec(wire("offer", offer))![1])};
        window.feed = setInterval(() => { n++; const to = ${JSON.stringify(mode)} === "feed-net" ? "192.0.2.1" : ${JSON.stringify(mode)} === "feed-mdns" ? crypto.randomUUID() + ".local" : own;
          if (${JSON.stringify(mode)} === "feed-late" && n % 2) return pc.addIceCandidate({ candidate: "candidate:" + (100 + n) + " 1 udp " + (1000 + n) + " 192.0.2." + n + " 9 typ host", sdpMid: "0" }).catch((e) => log.push(e.name));
          pc.addIceCandidate({ candidate: "candidate:" + (100 + n) + " 1 udp " + (1000 + n) + " " + to + " " + (10000 + n) + " typ host", sdpMid: "0" }).catch((e) => log.push(e.message)); }, 2000); })()`);
      await new Promise((ok) => setTimeout(ok, delay * 1000));
      await A.evaluate(`pc.setRemoteDescription({ type: "answer", sdp: ${JSON.stringify(wire("answer", answer))} })`);
      await new Promise((ok) => setTimeout(ok, 12000));
      out.push(`${mode} ${delay} A ${await A.evaluate("log.join()")} B ${await B.evaluate("log.join()")}`);
    } catch (e) { out.push(`${mode} ${delay} ERR ${(e as Error).message.slice(0, 300)}`); }
  }
  await b.close(); s.closeAllConnections(); s.close();
  throw new Error(`expected\n${out.map((l) => `Error: ${l}`).join("\n")}`);
});
