// The "Read a certificate" tool.
import { readCertificates, type Certificate } from "./cert.ts";
import { lang, t } from "./i18n.ts";
import { $, copyRow, errText, setStatus } from "./ui.ts";

const field = $<HTMLTextAreaElement>("cert-in"), hostField = $<HTMLInputElement>("cert-host"), pick = $<HTMLInputElement>("cert-file");
let file: Uint8Array<ArrayBuffer> | null = null, run = 0;

const short = (name: Certificate["subject"]): string => (["CN", "O", "OU"].map((k) => name.find(([key]) => key === k)?.[1]).find(Boolean) ?? name[0]?.[1] ?? "?");
const whole = (name: Certificate["subject"]): string => name.map(([k, v]) => `${k}=${v}`).join(", ");
const day = (time: number): string => new Date(time).toLocaleDateString(lang() === "tr" ? "tr-TR" : "en-GB", { dateStyle: "long", timeZone: "UTC" });

function card(c: Certificate, all: Certificate[]): HTMLElement {
  const item = document.createElement("li"), notes = Object.assign(document.createElement("ul"), { className: "notes" });
  item.append(Object.assign(document.createElement("b"), { textContent: short(c.subject) }));
  const left = Math.floor((c.until - Date.now()) / 86_400_000);
  item.append(Object.assign(document.createElement("p"), { className: "hint", textContent: `${day(c.from)} – ${day(c.until)}${left >= 0 ? ` · ${t("certLeft", { n: left })}` : ""}` }));
  for (const p of [...c.problems].sort((a, b) => Number(b.bad) - Number(a.bad))) notes.append(Object.assign(document.createElement("li"), { className: p.bad ? "bad" : "", textContent: t(`cert.${p.code}`, { host: hostField.value.trim() }) }));
  item.append(notes);
  const rows: [string, string][] = [
    ...(c.names.length ? [[t("certNames"), c.names.slice(0, 100).map((n) => n.value).join(", ")] as [string, string]] : []),
    [t("certSubject"), whole(c.subject)], [t("certIssuer"), c.selfIssued ? t("certItself") : whole(c.issuer)],
    ...(c.signedBy !== null ? [[t("certSigned"), short(all[c.signedBy]!.subject)] as [string, string]] : []),
    [t("certKind"), t(c.authority ? "certAuthority" : "certLeaf")],
    ...(c.uses.length ? [[t("certUses"), c.uses.join(", ")] as [string, string]] : []),
    ...(c.key ? [[t("certKey"), c.key.name === "RSA" ? `RSA ${c.key.bits}` : c.key.name] as [string, string]] : []),
    [t("certSignature"), c.signature], [t("certSerial"), c.serial], ["SHA-256", c.sha256], ["SHA-1", c.sha1],
  ];
  const table = Object.assign(document.createElement("table"), { className: "hashes" }), body = document.createElement("tbody");
  body.append(...rows.map(([name, value]) => copyRow(name, value)));
  table.append(body);
  item.append(table);
  return item;
}
export async function renderCerts(): Promise<void> {
  const mine = ++run, input = field.value.trim() ? field.value : file;
  let list: Certificate[] = [], error: unknown = null;
  if (input) try {
    const host = hostField.value.trim().replace(/^[a-z]+:\/\//i, "").replace(/[/:?#].*$/, "");
    list = await readCertificates(input, Date.now(), host);
  } catch (e) { error = e; }
  if (mine !== run) return;
  $("cert-status").textContent = "";
  if (error) setStatus("cert-status", errText(error), false);
  else if (list.length) {
    const bad = list.some((c) => c.problems.some((p) => p.bad));
    setStatus("cert-status", t(bad ? "certBad" : "certRead", { n: list.length }), !bad);
  }
  $("cert-out").replaceChildren(...list.map((c) => card(c, list)));
}
field.addEventListener("input", () => { file = null; pick.value = ""; void renderCerts(); });
hostField.addEventListener("input", () => { void renderCerts(); });
pick.addEventListener("change", async () => {
  const chosen = pick.files?.[0];
  if (!chosen) return;
  field.value = "";
  file = new Uint8Array(await chosen.slice(0, 2_000_000).arrayBuffer());
  await renderCerts();
});
