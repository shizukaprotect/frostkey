// Makes one HTML file that holds a note and a file, locked with a password. It opens in any browser, without
// FrostKey and without a network.
//
//   key      PBKDF2-HMAC-SHA-256 (1,000,000 rounds), because the page may only use what every browser has built in
//   data     AES-256-GCM over: length of the description, u32 | description, JSON | bytes of the file | zeros
//   in HTML  base64(salt, 16 | nonce, 12 | data); the round count is authenticated with the data
//
// The page forbids itself every network request, and scripts and styles other than its own (by their hashes).
import { concat, toBase64 } from "./bytes.ts";

export const PAGE_ROUNDS = 1_000_000;
export const MAX_PAGE_FILE = 25 * 1024 * 1024;
export interface PageContent { note: string; file?: { name: string; type: string; data: Uint8Array<ArrayBuffer> } }
export interface PageWords {
  lang: string; title: string; intro: string; password: string; open: string; working: string; wrong: string; save: string; old: string; hint: string;
}

const STYLE = `:root{color-scheme:light dark;--bg:#f7f7f5;--box:#fff;--line:#dcdcd6;--text:#17181c;--dim:#5b5e68;--main:#4b3cc4;--on:#fff;--red:#b3203a}
@media(prefers-color-scheme:dark){:root{--bg:#0c0d12;--box:#14161e;--line:#2a2d3a;--text:#eceef4;--dim:#a2a7b8;--main:#a899ff;--on:#0c0d12;--red:#ff8095}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--text);font:17px/1.5 system-ui,sans-serif}
main{width:100%;max-width:560px;padding:28px;background:var(--box);border:1px solid var(--line);border-radius:16px}
main.wide{max-width:900px}h1{margin:0 0 6px;font-size:24px}p{margin:0 0 16px;color:var(--dim)}form{display:grid;gap:12px}
input,button{font:inherit;padding:12px 14px;border-radius:10px;border:1px solid var(--line);background:var(--bg);color:var(--text);width:100%}
button{background:var(--main);border-color:var(--main);color:var(--on);font-weight:600;cursor:pointer}:focus-visible{outline:3px solid var(--main);outline-offset:2px}
#s{min-height:1.5em;margin:12px 0 0}#s.e{color:var(--red)}#n{margin:0 0 16px;white-space:pre-wrap;overflow-wrap:anywhere;color:var(--text);font:inherit}img{display:block;max-width:100%;margin:0 0 16px;border-radius:10px}[hidden]{display:none!important}`;

const SCRIPT = `(function(){"use strict";
var $=function(i){return document.getElementById(i)},box=$("d"),w=box.dataset,s=$("s");
function say(t,e){s.textContent=t;s.className=e?"e":""}
if(!window.crypto||!crypto.subtle||!window.TextDecoder){say(w.old,1);$("f").hidden=true;return}
$("f").addEventListener("submit",async function(ev){ev.preventDefault();var b=$("b");if(b.disabled)return;b.disabled=true;say(w.working);
try{var t=atob(box.textContent.trim()),a=new Uint8Array(t.length);for(var i=0;i<t.length;i++)a[i]=t.charCodeAt(i);
var e=new TextEncoder(),k=await crypto.subtle.importKey("raw",e.encode($("p").value),"PBKDF2",false,["deriveKey"]);
k=await crypto.subtle.deriveKey({name:"PBKDF2",hash:"SHA-256",salt:a.subarray(0,16),iterations:+w.rounds},k,{name:"AES-GCM",length:256},false,["decrypt"]);
var o=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv:a.subarray(16,28),additionalData:e.encode("FrostKey page 1 "+w.rounds)},k,a.subarray(28)));
var n=new DataView(o.buffer).getUint32(0),m=JSON.parse(new TextDecoder().decode(o.subarray(4,4+n)));
$("p").value="";$("f").hidden=true;$("i").hidden=true;say("");
if(m.note){$("n").textContent=m.note;$("n").hidden=false}
if(m.name){var f=o.slice(4+n,4+n+m.size),u=URL.createObjectURL(new Blob([f],{type:/^image\\/(png|jpeg|gif|webp)$/.test(m.type)?m.type:"application/octet-stream"}));
if(/^image\\/(png|jpeg|gif|webp)$/.test(m.type)){var g=new Image;g.alt=m.name;g.src=u;$("n").after(g);$("m").className="wide"}
var l=$("l");l.textContent=w.save+": "+m.name;l.hidden=false;l.onclick=function(){var x=document.createElement("a");x.href=u;x.download=m.name;document.body.append(x);x.click();x.remove()}}
$("o").hidden=false;$("o").focus()}catch(x){say(w.wrong,1);$("p").select()}b.disabled=false});
$("p").focus()})();`;

const escape = (s: string): string => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const enc = new TextEncoder();
const hash = async (text: string): Promise<string> => `'sha256-${toBase64(await crypto.subtle.digest("SHA-256", enc.encode(text)))}'`;

export async function lockedPage(content: PageContent, password: string, words: PageWords, rounds = PAGE_ROUNDS): Promise<string> {
  const { note, file } = content;
  if (!note.trim() && !file) throw new Error("write a note or choose a file");
  if (file && file.data.length > MAX_PAGE_FILE) throw new Error("the file can have up to 25 MB");
  if (!password) throw new Error("password is required");
  if ([...password].length < 8) throw new Error("the password needs at least 8 characters");
  const about = enc.encode(JSON.stringify({ note, ...(file ? { name: file.name, type: file.type, size: file.data.length } : {}) }));
  const size = 4 + about.length + (file?.data.length ?? 0), plain = new Uint8Array(Math.ceil(size / 4096) * 4096); // hides the exact length
  new DataView(plain.buffer).setUint32(0, about.length);
  plain.set(about, 4);
  if (file) plain.set(file.data, 4 + about.length);
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: rounds }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(`FrostKey page 1 ${rounds}`) }, key, plain);
  plain.fill(0);
  const locked = toBase64(concat(salt, iv, new Uint8Array(data)));
  const w = Object.fromEntries(Object.entries(words).map(([k, v]) => [k, escape(v)])) as unknown as PageWords;
  return `<!DOCTYPE html>
<html lang="${w.lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src ${await hash(SCRIPT)}; style-src ${await hash(STYLE)}; img-src blob:; form-action 'none'; base-uri 'none'">
<title>${w.title}</title>
<style>${STYLE}</style>
</head>
<body>
<main id="m">
<h1>${w.title}</h1>
<p id="i">${w.intro}${words.hint ? `<br>${w.hint}` : ""}</p>
<form id="f"><input id="p" type="password" aria-label="${w.password}" placeholder="${w.password}" autocomplete="off" required><button id="b">${w.open}</button></form>
<p id="s" role="status"></p>
<div id="o" tabindex="-1" hidden><pre id="n" hidden></pre><button id="l" type="button" hidden></button></div>
</main>
<script type="text/plain" id="d" data-rounds="${rounds}" data-working="${w.working}" data-wrong="${w.wrong}" data-save="${w.save}" data-old="${w.old}">${locked}</script>
<script>${SCRIPT}</script>
</body>
</html>
`;
}
