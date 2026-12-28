// The "Sign files" tool. Keys are files that the user keeps; nothing is stored here.
import { blobSource } from "./files.ts";
import { t } from "./i18n.ts";
import { keyIdText, newSignKey, openPrivateKey, parsePublicKey, privateKeyFile, publicKeyFile, publicKeyLine, signFile, verifyFile } from "./sign.ts";
import { $, copyRow, download, errText, isBusy, setBusy, setStatus } from "./ui.ts";

const picked = (id: string, message: string): File => {
  const file = $<HTMLInputElement>(id).files?.[0];
  if (!file) throw new Error(message);
  return file;
};
/** Keys and signatures are a few hundred bytes; a large file was picked by mistake. */
const smallText = async (file: File, message: string): Promise<string> => {
  if (file.size > 20_000) throw new Error(message);
  return file.text();
};
function onPress(button: string, status: string, work: (progress: (done: number) => void) => Promise<string>): void {
  const el = $(button);
  el.addEventListener("click", async () => {
    if (isBusy(el)) return;
    setBusy(el, true);
    setStatus(status, t("working"), true);
    try {
      setStatus(status, await work((done) => { $(status).textContent = `${t("working")} ${Math.round(done * 100)}%`; }), true);
    } catch (e) {
      setStatus(status, errText(e), false);
    } finally {
      setBusy(el, false);
    }
  });
}

onPress("sign-btn", "sign-status", async (progress) => {
  const file = picked("sign-file", "choose a file first");
  const keyFile = picked("sign-key", "choose the private key file first");
  const key = await openPrivateKey(await smallText(keyFile, "this is not a minisign private key"), $<HTMLInputElement>("sign-pw").value);
  const comment = $<HTMLInputElement>("sign-comment").value.trim() || `timestamp:${Math.floor(Date.now() / 1000)}\tfile:${file.name}\thashed`;
  const text = await signFile(blobSource(file), key, comment, progress);
  key.seed.fill(0);
  download(new Blob([text], { type: "text/plain" }), `${file.name}.minisig`);
  return t("signDone", { name: `${file.name}.minisig` });
});

onPress("check-btn", "check-status", async (progress) => {
  const file = picked("check-file", "choose a file first");
  const sig = await smallText(picked("check-sig", "choose the signature file first"), "this is not a minisign signature");
  const key = parsePublicKey($<HTMLInputElement>("check-key").value);
  const comment = await verifyFile(blobSource(file), sig, key, progress);
  return t("checkDone", { id: keyIdText(key.id), comment: comment.replaceAll("\t", " · ") });
});

let publicText = "", publicName = "";
onPress("signkey-btn", "signkey-status", async () => {
  const field = $<HTMLInputElement>("signkey-pw");
  const key = await newSignKey();
  const text = await privateKeyFile(key, field.value);
  key.seed.fill(0);
  publicText = publicKeyFile(key);
  publicName = `frostkey-${keyIdText(key.id)}.pub`;
  download(new Blob([text], { type: "text/plain" }), `frostkey-${keyIdText(key.id)}.key`);
  field.value = "";
  $("signkey-rows").replaceChildren(copyRow(t("signPublic"), publicKeyLine(key)));
  $("signkey-out").hidden = false;
  return t("signKeyDone", { name: `frostkey-${keyIdText(key.id)}.key` });
});
$("signkey-save").addEventListener("click", () => download(new Blob([publicText], { type: "text/plain" }), publicName));

/** After a change of language: the lines were written in the old one. */
export function renderSign(): void {
  for (const id of ["sign-status", "check-status", "signkey-status"]) $(id).textContent = "";
  const value = $("signkey-rows").querySelector("span")?.textContent;
  if (value) $("signkey-rows").replaceChildren(copyRow(t("signPublic"), value));
}
