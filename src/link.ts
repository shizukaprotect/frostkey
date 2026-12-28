// Looks at how a link is written, without opening it or asking anyone. Finding nothing does not make a link safe:
// whether a site is honest cannot be told from its address.

export type Finding =
  | "script" | "user" | "hidden" | "mixed" | "lookalike" | "similar" | "inside" | "borrowed" | "elsewhere"
  | "ip" | "http" | "port" | "short" | "anyone" | "forward" | "program" | "filename" | "foreign" | "deep";
export interface Report {
  text: string;
  /** As a person would read it, with the letters behind xn--. */
  host: string;
  /** The part that somebody registered: whoever owns this decides what the link shows. */
  owner: string;
  findings: { code: Finding; name?: string; bad: boolean }[];
  /** Where a link inside the link leads. */
  target: string | null;
  /** The same link without tags that follow people around, if it has any. */
  clean: string | null;
}

// ---------- who owns an address ----------
/** Endings under which names are registered one level further down. */
const SECOND = new Set(("com net org gov edu gen bel pol k12 av dr bbs name web tel info biz tv mil tsk kep co ac or ne go gob nom sch ltd plc me nhs police id my firm ind res asn art adv blog eco ong").split(" "));
/** Services where anyone can put pages under a name of their own. */
const SHARED = new Set(("github.io gitlab.io pages.dev workers.dev web.app firebaseapp.com netlify.app vercel.app herokuapp.com onrender.com surge.sh glitch.me repl.co replit.app blogspot.com " +
  "wordpress.com wixsite.com weebly.com godaddysites.com webflow.io framer.app carrd.co square.site myshopify.com azurewebsites.net azurestaticapps.net r2.dev trycloudflare.com ngrok.io ngrok-free.app " +
  "duckdns.org 000webhostapp.com altervista.org tilda.ws notion.site").split(" "));
const OPEN_PAGES = new Set("sites.google.com docs.google.com forms.gle drive.google.com storage.googleapis.com forms.office.com telegra.ph".split(" "));
const SHORT = new Set(("bit.ly t.co tinyurl.com goo.gl ow.ly is.gd v.gd buff.ly cutt.ly rebrand.ly rb.gy shorturl.at t.ly tiny.cc bl.ink lnkd.in s.id qr.ae soo.gd shorte.st adf.ly dub.sh urlz.fr u.to kisa.link").split(" "));

/** Addresses that are often imitated. The name before the first dot is what the others are compared with. */
const KNOWN = ("google.com gmail.com youtube.com facebook.com instagram.com whatsapp.com messenger.com twitter.com tiktok.com telegram.org discord.com snapchat.com linkedin.com pinterest.com reddit.com " +
  "netflix.com spotify.com twitch.tv amazon.com ebay.com aliexpress.com paypal.com apple.com icloud.com microsoft.com outlook.com office.com live.com github.com gitlab.com dropbox.com adobe.com yahoo.com " +
  "steampowered.com steamcommunity.com roblox.com epicgames.com binance.com coinbase.com kraken.com metamask.io booking.com airbnb.com fedex.com visa.com mastercard.com stripe.com wise.com revolut.com " +
  "openai.com chatgpt.com anthropic.com claude.ai cloudflare.com trendyol.com hepsiburada.com sahibinden.com yemeksepeti.com garantibbva.com.tr isbank.com.tr akbank.com yapikredi.com.tr ziraatbank.com.tr " +
  "vakifbank.com.tr halkbank.com.tr denizbank.com enpara.com kuveytturk.com.tr papara.com btcturk.com paribu.com turkiye.gov.tr turkcell.com.tr vodafone.com.tr turktelekom.com.tr").split(" ");
/** Belong to the companies above, although they look like imitations. */
const ALSO = new Set("microsoftonline.com paypalobjects.com githubassets.com discordapp.com facebookmail.com".split(" "));
const NAMES = new Map(KNOWN.map((d) => [d.split(".")[0]!, d]));
/** Names that are ordinary words too: alone they say nothing. */
const WORDS = new Set("apple visa live office wise stripe discord outlook booking messenger amazon turkiye telegram claude kraken reddit signal".split(" "));
const BAIT = /^(login|logon|signin|verify|verification|secure|security|account|accounts|support|update|wallet|bonus|gift|free|help|service|auth|confirm|billing|pay|payment|refund|unlock|giris|onay|dogrulama|guvenlik|guvenli|hesap|destek|odeme|iade|kampanya|hediye|cekilis|mobil|online|sube|bankacilik|edevlet|devlet|kargo|takip)$/;

/** The registered name in a host, roughly as the Public Suffix List has it. */
export function ownerOf(host: string): string {
  const parts = host.split("."), n = parts.length;
  if (n < 3) return host;
  const last = parts.slice(-2).join(".");
  const deeper = SHARED.has(last) || (parts[n - 1]!.length === 2 && SECOND.has(parts[n - 2]!));
  return parts.slice(deeper ? -3 : -2).join(".");
}

// ---------- letters ----------
/** Letters of other alphabets that look like ours. */
const TWINS: Record<string, string> = Object.fromEntries([
  "aаαɑ", "bЬв", "cсϲ", "dԁɗ", "eеєҽ", "fғ", "gɡց", "hһн", "iіıɩι¡", "jјϳ", "kкκ", "lӏ|ǀ", "mмṃ", "nпոη", "oоοօσ", "pрρ", "qԛգ", "rгɾ", "sѕʂ", "tтτ", "uυսц", "vνѵ", "wԝωա", "xхχ", "yуγүყ", "zᴢʐ",
].flatMap((row) => [...row.slice(1)].map((c) => [c.toLowerCase(), row[0]!])));
/** What a hurried reader sees: without accents, with look-alikes replaced. */
export function seenAs(label: string): string {
  const plain = [...label.toLowerCase().normalize("NFKD").replace(/\p{M}/gu, "")].map((c) => TWINS[c] ?? c).join("");
  return plain.replace(/rn/g, "m").replace(/vv/g, "w").replace(/0/g, "o").replace(/[1!]/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/4/g, "a").replace(/7/g, "t");
}
const PLAIN_NAMES = new Map([...NAMES].map(([name, domain]) => [seenAs(name), domain]));

/** Decodes a label that starts with xn-- (RFC 3492). */
export function fromPunycode(label: string): string {
  if (!label.startsWith("xn--")) return label;
  const text = label.slice(4), cut = text.lastIndexOf("-"), out = [...text.slice(0, Math.max(0, cut))];
  let code = 128, at = 0, bias = 72, k = cut + 1;
  for (let first = true; k < text.length; first = false) {
    const before = at;
    for (let weight = 1, base = 36; ; base += 36) {
      const c = text.charCodeAt(k++), digit = c >= 97 && c < 123 ? c - 97 : c >= 48 && c < 58 ? c - 22 : -1;
      if (digit < 0) return label;
      at += digit * weight;
      const limit = Math.min(26, Math.max(1, base - bias));
      if (digit < limit) break;
      weight *= 36 - limit;
    }
    const size = out.length + 1;
    let delta = Math.floor((at - before) / (first ? 700 : 2)), steps = 0;
    delta += Math.floor(delta / size);
    for (; delta > 455; steps += 36) delta = Math.floor(delta / 35);
    bias = steps + Math.floor((36 * delta) / (delta + 38));
    code += Math.floor(at / size);
    at %= size;
    if (code > 0x10ffff) return label;
    out.splice(at++, 0, String.fromCodePoint(code));
  }
  return out.join("");
}

/** One wrong, missing, extra or swapped letter. */
export function oneSlip(a: string, b: string): boolean {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  const x = a.slice(i), y = b.slice(i);
  return x.slice(1) === y.slice(1) || x.slice(1) === y || x === y.slice(1) || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
}

// ---------- the report ----------
const HIDDEN = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]/;
const FOLLOWERS = /^(utm_.+|fbclid|gclid|gbraid|wbraid|dclid|msclkid|yclid|igshid|igsh|mc_eid|mc_cid|_hsenc|_hsmi|mkt_tok|oly_enc_id|vero_id|ttclid|twclid|si|ref_src|ref_url|srsltid)$/i;
const PROGRAMS = /\.(exe|msi|scr|bat|cmd|com|pif|js|jse|vbs|vbe|wsf|hta|ps1|lnk|iso|img|apk|apkm|xapk|dmg|pkg|jar|docm|xlsm|pptm|reg|cpl|chm)$/i;

function innerLink(url: URL): string | null {
  const values = [...url.searchParams.values(), ...new URLSearchParams(url.hash.replace(/^#\??/, "")).values()];
  for (const v of values) {
    const s = /^https?%3a/i.test(v) ? decodeURIComponent(v) : v;
    try { if (/^(https?:)?\/\/[^/]/i.test(s) && ownerOf(new URL(s, url).hostname) !== ownerOf(url.hostname)) return new URL(s, url).href; } catch { /* not a link */ }
  }
  return null;
}

export function inspectLink(text: string): Report {
  const raw = text.trim(), findings: Report["findings"] = [];
  const add = (code: Finding, bad: boolean, name?: string): void => { if (!findings.some((f) => f.code === code)) findings.push({ code, bad, ...(name ? { name } : {}) }); };
  if (HIDDEN.test(raw)) add("hidden", true);
  const plain = raw.replace(new RegExp(HIDDEN.source, "g"), "");
  if (/^(javascript|data|vbscript|file|blob|intent|ms-[a-z-]+):/i.test(plain)) {
    add("script", true, /^[^:]+/.exec(plain)![0].toLowerCase());
    return { text: raw, host: "", owner: "", findings, target: null, clean: null };
  }
  if (/^[a-z][a-z0-9+-]*:(?!\/\/|\d)/i.test(plain)) throw new Error("this is not a web link");
  let url: URL;
  try { url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(plain) ? plain : `https://${plain}`); } catch { throw new Error("this is not a link"); }
  if (!/^https?:$/.test(url.protocol) || !url.hostname) throw new Error("this is not a web link");

  const labels = url.hostname.replace(/\.$/, "").split(".").map(fromPunycode), host = labels.join("."), owner = ownerOf(host);
  const name = owner.split(".")[0]!, ending = owner.slice(name.length + 1), shared = SHARED.has(owner.split(".").slice(-2).join("."));
  const ip = /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[");
  if (url.username || url.password) add("user", true, url.username ? decodeURIComponent(url.username).slice(0, 60) : "");
  if (ip) add("ip", true);
  else if (!host.includes(".") && host !== "localhost") throw new Error("this is not a link");

  // ----- imitated names -----
  const genuine = KNOWN.includes(owner) || ALSO.has(owner);
  if (!ip && !genuine) {
    // letters of two alphabets in one word are hardly ever honest
    if (labels.some((l) => /[a-z]/i.test(l) && /[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}\p{Script=Cherokee}]/u.test(l))) add("mixed", true);
    const model = NAMES.get(name), seen = seenAs(name), twin = PLAIN_NAMES.get(seen);
    if (model && !shared) {
      const national = /^(com?\.)?[a-z]{2}$/.test(ending) || ending === "com";
      if (!national && !WORDS.has(name)) add("elsewhere", false, model);
    } else if (twin && !shared) add("lookalike", true, twin);
    else {
      const parts = name.split(/[-_]/), bait = parts.some((p) => BAIT.test(p));
      for (const p of parts) {
        const known = PLAIN_NAMES.get(seenAs(p));
        if (known && (parts.length > 1 || shared) && (!WORDS.has(known.split(".")[0]!) || bait)) add("borrowed", true, known);
      }
      if (!findings.some((f) => f.code === "borrowed")) {
        for (const [known, domain] of PLAIN_NAMES) {
          if (WORDS.has(domain.split(".")[0]!)) continue;
          if (seen.length > known.length && known.length > 4 && (seen.startsWith(known) || seen.endsWith(known)) && BAIT.test(seen.startsWith(known) ? seen.slice(known.length) : seen.slice(0, -known.length))) add("borrowed", true, domain);
          else if (known.length > 5 && seen.length > 5 && oneSlip(seen, known)) add("similar", true, domain);
        }
      }
    }
    // paypal.com.example.net
    const front = labels.slice(0, labels.length - owner.split(".").length);
    for (const domain of KNOWN) if (`.${front.join(".")}.`.includes(`.${domain}.`) || front.some((l) => l.replaceAll("-", ".") === domain)) add("inside", true, domain);
    for (const l of front) { const known = PLAIN_NAMES.get(seenAs(l)); if (known && !WORDS.has(known.split(".")[0]!)) add("inside", true, known); }
    if (labels.slice(0, -1).some((l) => /[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}]/u.test(l)) && /^[a-z]+$/.test(labels.at(-1)!)) add("foreign", false);
  }

  // ----- the rest of the address -----
  if (SHORT.has(owner)) add("short", false);
  if (shared || OPEN_PAGES.has(host)) add("anyone", false, shared ? owner.split(".").slice(1).join(".") : host);
  if (url.protocol === "http:" && host !== "localhost") add("http", false);
  if (url.port) add("port", false, url.port);
  if (labels.length > 5) add("deep", false);
  if (/\.(zip|mov)$/.test(host)) add("filename", true);
  let path = url.pathname;
  try { path = decodeURIComponent(path); } catch { /* as it is */ }
  if (PROGRAMS.test(path)) add("program", false, /[^/]*$/.exec(path)![0].slice(-60));
  const target = innerLink(url);
  if (target) add("forward", false);
  const cleaned = new URL(url.href);
  for (const key of [...cleaned.searchParams.keys()]) if (FOLLOWERS.test(key)) cleaned.searchParams.delete(key);
  const changed = [...cleaned.searchParams.keys()].length !== [...url.searchParams.keys()].length;
  return { text: raw, host: url.port ? `${host}:${url.port}` : host, owner: ip ? host : owner, findings, target, clean: changed ? cleaned.href : null };
}

/** The links in a message, or the whole text if it is a single one. */
export function linksIn(text: string): string[] {
  const s = text.trim();
  if (!s) return [];
  if (!/\s/.test(s)) return [s];
  const found = s.match(/(?:https?:\/\/|www\.)[^\s<>"'“”«»]+|(?<![@\w.-])(?:[\p{L}\p{N}-]+\.)+(?:com|net|org|info|xyz|top|online|site|shop|club|live|app|link|click|io|co|me|ly|tr|gov|biz|icu|vip|store|website|space|cc|to)(?:\/[^\s<>"'“”«»]*)?(?![\p{L}\p{N}])/giu) ?? [];
  return [...new Set(found.map((l) => l.replace(/[.,;:!?)\]]+$/, "")))].slice(0, 30);
}
