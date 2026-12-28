import { test } from "node:test";
import assert from "node:assert/strict";
import { packSession, sessionCode, unpackSession } from "../src/signal.ts";
import { Receiver, safeName, Sender, type Incoming } from "../src/transfer.ts";

const PRINT = Array.from({ length: 32 }, (_, i) => (i * 7).toString(16).toUpperCase().padStart(2, "0")).join(":");
const sdp = (setup: string, ...addresses: string[]): string => ["v=0", "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", ...addresses.map((a, i) => `a=candidate:${i} 1 udp ${2_000_000 - i} ${a} typ host generation 0`),
  "a=candidate:9 1 tcp 1518 192.168.1.5 9 typ host tcptype active", "a=candidate:8 1 udp 99 203.0.113.9 5000 typ srflx raddr 0.0.0.0 rport 0", "a=ice-ufrag:QSyM", "a=ice-pwd:HrBGe1MJdwmeRJLaBeOyS/sA", `a=fingerprint:sha-256 ${PRINT}`, `a=setup:${setup}`, "a=mid:0"].join("\r\n");
const found = (s: string): string[] => [...s.matchAll(/^a=candidate:\d+ 1 udp \d+ (\S+ \d+) typ host\r?$/gm)].map((m) => m[1]!);

test("a handshake survives the trip through the code", () => {
  const all = ["192.168.1.5 50000", "3ad0b3a3-3801-49ff-ad6d-bb9bb83abbdb.local 55375", "2001:db8:0:0:0:0:a:1 65535"];
  for (const [type, setup] of [["offer", "actpass"], ["answer", "active"], ["answer", "passive"]] as const) {
    const code = packSession({ type, sdp: sdp(setup, ...all) }), back = unpackSession(`https://example.org/x/#send=${code}`);
    assert.ok(code.length < 230, String(code.length));
    assert.equal(back.type, type);
    for (const line of ["a=ice-ufrag:QSyM", "a=ice-pwd:HrBGe1MJdwmeRJLaBeOyS/sA", `a=fingerprint:sha-256 ${PRINT}`, `a=setup:${setup}`]) assert.ok(back.sdp.includes(`${line}\r\n`), line);
    assert.deepEqual(found(back.sdp), [all[0], all[1], "2001:0db8:0000:0000:0000:0000:000a:0001 65535"]);
    assert.equal(packSession(back), code);
  }
  assert.deepEqual(found(unpackSession(packSession({ type: "offer", sdp: sdp("actpass", "127.0.0.1 1", "10.0.0.2 2", "::1 3") })).sdp), ["10.0.0.2 2"]);
  assert.deepEqual(found(unpackSession(packSession({ type: "offer", sdp: sdp("actpass", "127.0.0.1 1") })).sdp), ["127.0.0.1 1"]);
  assert.throws(() => packSession({ type: "offer", sdp: sdp("actpass") }), /no network/);
  assert.throws(() => packSession({ type: "offer", sdp: "v=0" }), /cannot connect/);
});

test("a made-up code cannot smuggle anything in", () => {
  const code = packSession({ type: "offer", sdp: sdp("actpass", "10.0.0.2 2") }), raw = Buffer.from(code.slice(5), "base64url");
  for (let i = 0; i < raw.length; i++) for (const x of [0, 10, 13, 255]) {
    const b = Buffer.from(raw);
    b[i] = x;
    let s = "";
    try { s = unpackSession(`FKS1.${b.toString("base64url")}`).sdp; } catch (e) { assert.match((e as Error).message, /not a code/); continue; }
    assert.ok(s.split("\r\n").every((line) => /^([vosctm]=[ -~]+|a=[ -~]+|)$/.test(line)) && s.split("\r\n").length === 17, s);
  }
  for (const bad of ["", "FKS1.", code.slice(0, 80), `${code}AAAA`]) assert.throws(() => unpackSession(bad), /not a code/, bad);
  assert.equal(sessionCode("hello"), null);
});

const collect = (): { got: Incoming[]; receiver: Receiver } => { const got: Incoming[] = []; return { got, receiver: new Receiver((x) => got.push(x)) }; };

test("files and texts arrive in order, and slowly if the other side is slow", async () => {
  const { got, receiver } = collect();
  let waiting = 0, most = 0, stops = 0;
  const sender = new Sender({
    send: (d) => { waiting += typeof d === "string" ? d.length : d.byteLength; most = Math.max(most, waiting); receiver.take(d); },
    get bufferedAmount() { return waiting; },
    drained: async () => { stops++; waiting = 0; },
  });
  const data = Buffer.alloc(9_000_001, "frost"), done: number[] = [];
  await Promise.all([sender.file(new File([data], "../a/büyük.bin", { type: "text/html" }), (d) => done.push(d)), sender.file(new File([], "leer.txt"), () => {}), sender.text("ş".repeat(25_000))]);
  const files = got.filter((x) => x.kind === "file");
  assert.deepEqual(files.map((f) => [f.name, f.blob.size, f.blob.type]), [["büyük.bin", 9_000_001, "application/octet-stream"], ["leer.txt", 0, "application/octet-stream"]]);
  assert.ok(data.equals(Buffer.from(await files[0]!.blob.arrayBuffer())));
  assert.deepEqual(got.filter((x) => x.kind === "text"), [{ kind: "text", text: "ş".repeat(25_000) }]);
  assert.equal(done.at(-1), 1);
  assert.ok(stops > 3 && most < 1_200_000, `${stops} ${most}`);
});

test("nonsense from the other side ends the file, not the page", () => {
  const { got, receiver } = collect(), start = (size: unknown): string => JSON.stringify({ t: "file", id: 1, name: "a", type: "", size });
  for (const m of ["{", "null", "[]", "5", new ArrayBuffer(3), start(-1), start(1e12), start("5"), JSON.stringify({ t: "end", id: 1 })]) receiver.take(m);
  assert.deepEqual(got, []);
  receiver.take(start(4));
  receiver.take(new ArrayBuffer(5));
  assert.deepEqual(got.map((x) => x.kind), ["start", "broken"]);
  receiver.take(start(4));
  receiver.take(JSON.stringify({ t: "end", id: 1 }));
  receiver.take(start(4));
  receiver.stop();
  assert.deepEqual(got.map((x) => x.kind), ["start", "broken", "start", "broken", "start", "broken"]);
  assert.deepEqual(["C:\\x\\a.txt", "a\u202egpj.exe", "..", "", ".profile", "a/b/"].map(safeName), ["a.txt", "a_gpj.exe", "_", "file", "_profile", "file"]);
});
