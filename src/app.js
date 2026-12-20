import {
  analyzePassword, generatePassword, digest, HASHES, encryptText, decryptText, decodeJwt,
} from "./core.js";

const $ = (id) => document.getElementById(id);

// ---------- tabs ----------
const tabs = document.querySelectorAll(".tabs button");
function show(name) {
  tabs.forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === name)));
  document.querySelectorAll(".panel").forEach((p) => { p.hidden = p.id !== name; });
  history.replaceState(null, "", `#${name}`);
}
tabs.forEach((b) => b.addEventListener("click", () => show(b.dataset.tab)));
if (location.hash && $(location.hash.slice(1))) show(location.hash.slice(1));

async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    if (button) { const t = button.textContent; button.textContent = "Copied"; setTimeout(() => { button.textContent = t; }, 1200); }
  } catch { /* clipboard blocked: the text is still selectable */ }
}

// ---------- strength ----------
const COLORS = ["var(--red)", "var(--red)", "var(--amber)", "var(--teal)", "var(--ice)"];
function renderStrength() {
  const r = analyzePassword($("pw").value);
  $("meter-bar").style.width = $("pw").value ? `${Math.max(6, Math.min(100, r.entropy / 1.2))}%` : "0";
  $("meter-bar").style.background = COLORS[r.score];
  $("pw-label").textContent = $("pw").value ? r.label : "–";
  $("pw-entropy").textContent = $("pw").value ? `${r.entropy} bits` : "–";
  $("pw-time").textContent = $("pw").value ? r.crackTime : "–";
  $("pw-notes").replaceChildren(...r.notes.map((n) => Object.assign(document.createElement("li"), { textContent: n })));
}
$("pw").addEventListener("input", renderStrength);
$("pw-toggle").addEventListener("click", () => {
  const hidden = $("pw").type === "password";
  $("pw").type = hidden ? "text" : "password";
  $("pw-toggle").textContent = hidden ? "Hide" : "Show";
});

// ---------- generator ----------
function generate() {
  const sets = [...document.querySelectorAll(".checks input:checked")].map((c) => c.value);
  try { $("gen-out").textContent = generatePassword(Number($("gen-len").value), sets); }
  catch (e) { $("gen-out").textContent = e.message; }
}
$("gen-len").addEventListener("input", () => { $("gen-len-v").textContent = $("gen-len").value; generate(); });
document.querySelectorAll(".checks input").forEach((c) => c.addEventListener("change", generate));
$("gen-btn").addEventListener("click", generate);
$("gen-copy").addEventListener("click", (e) => copy($("gen-out").textContent, e.currentTarget));
generate();

// ---------- hash ----------
let hashRun = 0;
async function renderHashes(data) {
  const run = ++hashRun;
  const rows = await Promise.all(HASHES.map(async (h) => [h, await digest(h, data)]));
  if (run !== hashRun) return; // a newer input arrived meanwhile
  $("hash-out").replaceChildren(...rows.map(([h, v]) => {
    const tr = document.createElement("tr");
    const a = document.createElement("td"); a.textContent = h;
    const b = document.createElement("td"); b.textContent = v; b.title = "Click to copy";
    b.addEventListener("click", () => copy(v));
    tr.append(a, b);
    return tr;
  }));
}
$("hash-in").addEventListener("input", () => renderHashes($("hash-in").value));
$("hash-file").addEventListener("change", async () => {
  const f = $("hash-file").files[0];
  if (f) renderHashes(new Uint8Array(await f.arrayBuffer()));
});
renderHashes("");

// ---------- encrypt ----------
function status(msg, ok) { $("enc-status").textContent = msg; $("enc-status").className = `status ${ok ? "ok" : "err"}`; }
async function runCipher(mode) {
  const input = $("enc-in").value, pw = $("enc-pw").value;
  if (!pw) return status("Enter a password first.", false);
  status(mode === "enc" ? "Deriving key and encrypting…" : "Deriving key and decrypting…", true);
  try {
    $("enc-out").value = mode === "enc" ? await encryptText(input, pw) : await decryptText(input, pw);
    status(mode === "enc" ? "Encrypted. Share the payload; send the password another way." : "Decrypted and authenticated.", true);
  } catch (e) {
    $("enc-out").value = "";
    status(e.message, false);
  }
}
$("enc-btn").addEventListener("click", () => runCipher("enc"));
$("dec-btn").addEventListener("click", () => runCipher("dec"));

// ---------- JWT ----------
$("jwt-in").addEventListener("input", () => {
  const t = $("jwt-in").value.trim();
  $("jwt-h").textContent = ""; $("jwt-p").textContent = "";
  if (!t) return $("jwt-warn").replaceChildren();
  try {
    const r = decodeJwt(t);
    $("jwt-h").textContent = JSON.stringify(r.header, null, 2);
    $("jwt-p").textContent = JSON.stringify(r.payload, null, 2);
    $("jwt-warn").replaceChildren(...r.warnings.map((w) => Object.assign(document.createElement("li"), { textContent: w })));
  } catch (e) {
    $("jwt-warn").replaceChildren(Object.assign(document.createElement("li"), { textContent: e.message }));
  }
});
