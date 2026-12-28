import { test } from "node:test";
import assert from "node:assert/strict";
import { domainToUnicode } from "node:url";
import { fromPunycode, inspectLink, linksIn, oneSlip, ownerOf, seenAs } from "../src/link.ts";

const codes = (link: string): string[] => inspectLink(link).findings.map((f) => f.code);
const bad = (link: string): boolean => inspectLink(link).findings.some((f) => f.bad);

test("imitations are found", () => {
  const cases: [string, string][] = [
    ["https://paypa1.com/login", "lookalike"], ["https://rnicrosoft.com", "lookalike"], ["https://g00gle.com", "lookalike"], ["https://аррӏе.com", "lookalike"], ["https://gаrantibbva.com.tr", "mixed"],
    ["https://faceboook.com", "similar"], ["https://instagarm.com", "similar"], ["https://trendyoll.com", "similar"], ["https://ziraatbnk.com", "similar"],
    ["https://paypal.com.example.net", "inside"], ["https://www.turkiye.gov.tr.basvuru.top", "inside"], ["https://netflix.example.org", "inside"], ["https://paypal-com.example.org", "inside"],
    ["https://garantibbva-giris.com", "borrowed"], ["https://apple-support.net", "borrowed"], ["https://hesap-instagram.com", "borrowed"], ["https://akbankdestek.com", "borrowed"], ["https://netflix.github.io", "borrowed"],
    ["https://paypal.xyz", "elsewhere"], ["https://google.com@example.com/a", "user"], ["https://google.com%2f@example.com", "user"],
    ["http://3232235777/", "ip"], ["http://0x7f.1/", "ip"], ["https://[::1]/", "ip"], ["https://fatura.zip", "filename"], ["javascript:alert(1)", "script"], ["data:text/html,x", "script"],
    ["https://exam\u200bple.com", "hidden"], ["https://bit.ly/x", "short"], ["https://my.web.app", "anyone"], ["https://sites.google.com/view/x", "anyone"], ["https://example.com:8443", "port"],
    ["https://example.com/a/fatura.pdf.exe", "program"], ["https://a.b.c.d.example.com", "deep"], ["http://example.com", "http"], ["https://пример.com", "foreign"],
  ];
  for (const [link, code] of cases) assert.ok(codes(link).includes(code), `${link}: ${codes(link).join(", ")}`);
});

test("honest addresses get no warning", () => {
  for (const link of ["https://www.google.com/search?q=a", "https://google.com.tr", "https://www.amazon.de/dp/1", "https://amazon.co.uk", "https://github.com/shizukaprotect", "https://shizukaprotect.github.io/frostkey/", "https://tr.wikipedia.org/wiki/Ankara",
    "https://www.turkiye.gov.tr", "https://internetsubesi.garantibbva.com.tr", "https://apple-pie-recipes.com", "https://office-chairs.com", "https://visa-guide.org", "https://apple.stackexchange.com", "https://münchen.de", "https://çiçek.com.tr",
    "https://news.ycombinator.com", "https://login.microsoftonline.com", "https://accounts.google.com", "example.com", "https://live-music.co.uk", "https://hurriyet.com.tr", "https://stackoverflow.com", "https://nytimes.com", "https://中文.com"]) {
    assert.equal(bad(link), false, `${link}: ${codes(link).join(", ")}`);
  }
});

test("the owner is the registered name", () => {
  for (const [host, owner] of [["a.b.example.com", "example.com"], ["www.x.com.tr", "x.com.tr"], ["a.x.co.uk", "x.co.uk"], ["me.github.io", "me.github.io"], ["x.com", "x.com"], ["a.t.me", "t.me"]] as const) assert.equal(ownerOf(host), owner);
});

test("links inside links, and links without tags", () => {
  assert.equal(inspectLink("https://www.google.com/url?q=https%3A%2F%2Fexample.net%2Fa&sa=D").target, "https://example.net/a");
  assert.equal(inspectLink("https://example.com/?next=https%253A%252F%252Fexample.net").target, "https://example.net/");
  assert.equal(inspectLink("https://example.com/?next=https://www.example.com/a").target, null);
  assert.equal(inspectLink("https://example.com/a?utm_source=x&id=5&fbclid=y#b").clean, "https://example.com/a?id=5#b");
  assert.equal(inspectLink("https://example.com/a?id=5").clean, null);
});

test("Punycode agrees with Node", () => {
  for (const s of ["münchen", "çiçekçi", "пример", "日本語", "bücher-und-mehr", "ğüşiöç", "аррӏе", "x日y本z"]) {
    const coded = new URL(`https://${s}.com`).hostname;
    assert.equal(coded.split(".").map(fromPunycode).join("."), domainToUnicode(coded));
  }
  assert.equal(fromPunycode("xn--!!"), "xn--!!");
});

test("small parts", () => {
  assert.equal(seenAs("PАYРAL"), "paypal");
  for (const [a, b, yes] of [["google", "gogle", true], ["google", "googel", true], ["google", "goggle", true], ["google", "google", false], ["google", "gaggle", false]] as const) assert.equal(oneSlip(a, b), yes, a + b);
  assert.deepEqual(linksIn("Bak: https://a.com/x. Sonra (www.b.net) ve c.xyz/y! ada@d.com 3.5 saat."), ["https://a.com/x", "www.b.net", "c.xyz/y"]);
  assert.deepEqual(linksIn("  "), []);
  for (const text of ["merhaba", "mailto:a@b.com", "https://", "ftp://example.com"]) assert.throws(() => inspectLink(text), /not a (web )?link/, text);
});
