// The "Two-step code" tool. The secret stays in the page only: it is not saved, and it is cleared like
// a password when the page has been in the background for a while.
import { toBase32 } from "./base32.ts";
import { t } from "./i18n.ts";
import { codeFor, counterAt, otpLink, parseOtp, type Otp, type OtpHash } from "./otp.ts";
import { showQr } from "./qr-ui.ts";
import { $, copy, errText, fieldError, setStatus } from "./ui.ts";

const field = $<HTMLInputElement>("otp-in");
const hash = $<HTMLSelectElement>("otp-hash");
const digits = $<HTMLSelectElement>("otp-digits");
const period = $<HTMLSelectElement>("otp-period");
let otp: Otp | null = null;
let shown = -1; // the counter whose code is on the page
let timer: ReturnType<typeof setInterval> | undefined;
let code = "";
/** "123 456" is easier to type than "123456"; it is copied without the space. */
const spaced = (text: string): string => text.replace(text.length === 8 ? /^(....)/ : /^(...)/, "$1 ");

async function tick(): Promise<void> {
  if (!otp) return;
  const now = otp, seconds = Date.now() / 1000, counter = counterAt(now, seconds);
  if (now.period !== null) {
    const left = now.period - (seconds % now.period);
    $("otp-left").textContent = t("otpLeft", { s: Math.ceil(left) });
    $<HTMLProgressElement>("otp-bar").value = left / now.period;
  }
  if (counter === shown) return;
  shown = counter;
  const [current, next] = await Promise.all([codeFor(now, counter), codeFor(now, counter + 1)]);
  if (otp !== now || shown !== counter) return; // edited meanwhile
  code = current;
  $("otp-code").textContent = spaced(current);
  $("otp-next").textContent = spaced(next);
}
export function renderOtp(): void {
  clearInterval(timer);
  otp = null;
  shown = -1;
  code = "";
  fieldError("otp-in", null);
  $("otp-status").textContent = "";
  $("otp-code").textContent = $("otp-next").textContent = "";
  if (field.value.trim()) {
    try {
      otp = parseOtp(field.value);
      const link = field.value.includes("://");
      for (const el of [hash, digits, period]) el.disabled = link; // the link says it all
      if (!link) otp = { ...otp, hash: hash.value as OtpHash, digits: Number(digits.value), period: Number(period.value) };
      const name = [otp.issuer, otp.account].filter(Boolean).join(", ");
      if (name) setStatus("otp-status", t("otpFor", { name }), true);
    } catch (e) {
      setStatus("otp-status", errText(e), false);
      fieldError("otp-in", "otp-status");
    }
  } else for (const el of [hash, digits, period]) el.disabled = false;
  $("otp-out").hidden = !otp;
  $("otp-time").hidden = $("otp-later").hidden = otp?.period === null;
  $("otp-count").hidden = otp?.period !== null || !otp;
  if (!otp) return;
  if (otp.period === null) $("otp-count").textContent = t("otpCounter", { n: otp.counter });
  else timer = setInterval(() => { void tick(); }, 500);
  void tick();
}
field.addEventListener("input", renderOtp);
for (const el of [hash, digits, period]) el.addEventListener("change", renderOtp);
$("otp-copy").addEventListener("click", (e) => { if (code) void copy(code, e.currentTarget as HTMLElement, true); });
$("otp-qr").addEventListener("click", () => { if (otp) showQr(otpLink(otp)); });
$("otp-new").addEventListener("click", () => {
  field.value = toBase32(crypto.getRandomValues(new Uint8Array(20))); // 160 bits, as RFC 4226 recommends
  renderOtp();
});
$("otp-show").addEventListener("click", () => {
  const hide = field.type === "text";
  field.type = hide ? "password" : "text";
  labelShow();
});
export function labelShow(): void { $("otp-show").textContent = t(field.type === "text" ? "hide" : "show"); }
