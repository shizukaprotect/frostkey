// The "Convert" tool: says what a text is, and shows it in the other encodings.
import { toBase32 } from "./base32.ts";
import { toBase64, toBase64Url, toHex } from "./bytes.ts";
import { asText, decode, fileKind, guess, MAX_TEXT, toUrl, type Encoding, type Reading } from "./convert.ts";
import { lang, t } from "./i18n.ts";
import { $, copyRow, download, errText, fieldError, fillTool, setStatus, TOOL_FIELDS } from "./ui.ts";

const field = $<HTMLTextAreaElement>("conv-in");
const from = $<HTMLSelectElement>("conv-from");
let bytes: Uint8Array<ArrayBuffer> | null = null;

function timeRows(time: number): [string, string][] {
  const d = new Date(time);
  return [
    [t("convLocal"), d.toLocaleString(lang() === "tr" ? "tr-TR" : "en-GB", { dateStyle: "full", timeStyle: "medium" })],
    ["UTC", d.toISOString()],
    ["Unix", String(Math.floor(time / 1000))],
    ["Unix (ms)", String(time)],
  ];
}
function describe(r: Reading): string {
  const name = t(`conv.${r.kind}`, { version: r.detail ?? "" });
  if (r.kind === "hex" && r.detail) return t("convHash", { name: r.detail });
  const file = r.bytes && r.kind !== "text" && fileKind(r.bytes);
  return file ? `${name}, ${t("convFile", { name: file })}` : name;
}
export function renderConvert(): void {
  const value = field.value;
  let rows: [string, string][] = [];
  bytes = null;
  fieldError("conv-in", null);
  $("conv-status").textContent = "";
  $("conv-tool").hidden = $("conv-next").hidden = $("conv-save").hidden = true;
  if (value.trim()) {
    try {
      if (value.length > MAX_TEXT) throw new Error("the text is too long");
      const r: Reading = from.value === "guess" ? guess(value) : { kind: from.value as Encoding, bytes: decode(value, from.value as Encoding) };
      if (from.value === "guess") setStatus("conv-status", t("convLooks", { what: describe(r) }), true);
      if (r.kind in TOOL_FIELDS) {
        $("conv-tool").setAttribute("href", `#${r.kind}`);
        $("conv-tool").hidden = false;
      }
      if (r.time !== undefined) rows = timeRows(r.time);
      if (r.bytes) {
        bytes = r.bytes;
        const text = r.kind === "text" ? null : asText(bytes);
        if (text !== null) rows.push([t("convText"), text]);
        $("conv-next").hidden = !text;
        $("conv-save").hidden = r.kind === "text" || r.kind === "uuid" || text !== null;
        const forms: [Encoding | "", string, string][] = [
          ["base64", "Base64", toBase64(bytes)], ["", "Base64url", toBase64Url(bytes)], ["base32", "Base32", toBase32(bytes, true)],
          ["hex", "Hex", toHex(bytes)], ["url", "URL", toUrl(bytes)],
        ];
        rows.push(...forms.filter(([kind]) => kind !== r.kind).map(([, name, text]): [string, string] => [name, text]));
      }
    } catch (e) {
      setStatus("conv-status", errText(e), false);
      fieldError("conv-in", "conv-status");
    }
  }
  $("conv-out").replaceChildren(...rows.map(([name, text]) => copyRow(name, text)));
}
field.addEventListener("input", renderConvert);
from.addEventListener("change", renderConvert);
$("conv-tool").addEventListener("click", () => fillTool($("conv-tool").getAttribute("href")!.slice(1), field.value));
$("conv-next").addEventListener("click", () => {
  field.value = (bytes && asText(bytes)) ?? "";
  from.value = "guess";
  renderConvert();
  field.focus();
});
$("conv-save").addEventListener("click", () => { if (bytes) download(new Blob([bytes]), "frostkey.bin"); });
