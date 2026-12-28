// The "Random keys" tool: UUIDs, and random bytes in the usual spellings.
import { toBase64, toBase64Url, toHex } from "./bytes.ts";
import { t } from "./i18n.ts";
import { uuid4, uuid7 } from "./random.ts";
import { $, copyRow } from "./ui.ts";

const kind = $<HTMLSelectElement>("random-kind");
const count = $<HTMLSelectElement>("random-count");
let values: string[] = [];

function one(): string {
  if (kind.value === "uuid4") return uuid4();
  if (kind.value === "uuid7") return uuid7(Date.now());
  const [form, bits] = kind.value.split("-");
  const bytes = crypto.getRandomValues(new Uint8Array(Number(bits) / 8));
  return form === "hex" ? toHex(bytes) : form === "base64url" ? toBase64Url(bytes) : toBase64(bytes);
}
export function renderRandom(): void {
  const secret = !kind.value.startsWith("uuid"); // keys are wiped from the clipboard later, identifiers are not
  $("random-out").replaceChildren(...values.map((value, i) => copyRow(t("nth", { n: i + 1 }), value, secret)));
}
function make(): void {
  values = Array.from({ length: Number(count.value) }, one);
  renderRandom();
}
for (const el of [kind, count]) el.addEventListener("change", make);
$("random-btn").addEventListener("click", make);
make();
