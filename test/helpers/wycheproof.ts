// FrostKey against Wycheproof (https://github.com/C2SP/wycheproof): tokens, keys and ciphertexts built to
// get past careless code. The vectors are not part of this repository; WYCHEPROOF names the folder that
// holds them (testvectors_v1). The same cases run in Node and, in the browser tests, in every engine.
import { readFileSync } from "node:fs";
import { join } from "node:path";

export const FOLDER = process.env["WYCHEPROOF"];

export type Kind = "jws" | "x25519" | "aes-gcm" | "chacha20-poly1305" | "hkdf" | "hmac" | "ml-kem";
/** Answers: "ok" (accepted, and the bytes are right), "weak" (accepted with a warning about the key), "wrong", "refused". */
export type Answer = "ok" | "weak" | "wrong" | "refused";
export interface Case { id: string; kind: Kind; in: Record<string, string>; want: Answer }
/** Where to load FrostKey's modules from. */
export type Modules = Record<"core" | "ageKeys" | "mlkem" | "chacha" | "hkdf" | "hmac" | "sha2", string>;

interface Vector { tcId: number; comment: string; result: "valid" | "invalid" | "acceptable"; [field: string]: unknown }
interface Group { tests: Vector[]; [field: string]: unknown }

export const load = (file: string): Group[] =>
  (JSON.parse(readFileSync(join(FOLDER!, `${file}_test.json`), "utf8")) as { testGroups: Group[] }).testGroups;

// Where FrostKey answers differently from Wycheproof, on purpose. Anything else that differs is a failure,
// and so is an entry here that no longer differs.
const WARNED = "the signature is right; FrostKey says so and warns that the key is weak";
const LABEL = "the key is labelled for another algorithm than the token uses";
const STRAY = "the token has a character that is not base64url";
const SAME = "byte for byte the same token as case 357, which is valid: the padding it is named after is missing";
export const DIFFERENT: Record<string, [Answer, string]> = {
  "json_web_crypto 46": ["weak", WARNED], // ROCA
  "json_web_key 7": ["weak", WARNED], // ROCA
  "json_web_key 8": ["weak", WARNED], // RSA with 1024 bits
  "json_web_key 10": ["weak", WARNED], // short secrets
  "json_web_key 11": ["weak", WARNED],
  "json_web_key 12": ["weak", WARNED],
  "json_web_signature 346": ["refused", LABEL],
  "json_web_signature 347": ["refused", LABEL],
  "json_web_signature 350": ["refused", LABEL],
  "json_web_signature 351": ["refused", LABEL],
  "json_web_signature 372": ["refused", STRAY],
  "json_web_signature 373": ["refused", STRAY],
  "json_web_signature 367": ["ok", SAME],
  "json_web_signature 370": ["ok", SAME],
};

// Firefox refuses the X25519 public values 2p and 2p+1 outright; the other engines compute with them. Either is
// safe, and no key generator makes such a value: a real public key is smaller than p.
const MAY_REFUSE = new Set(["x25519 94", "x25519 95"]);

function collect(kind: Kind, file: string, pick: (t: Vector, g: Group) => Record<string, unknown> | null, zero?: (t: Vector) => boolean): Case[] {
  return load(file).flatMap((g) => g.tests.flatMap((t): Case[] => {
    const input = pick(t, g);
    if (!input) return [];
    const id = `${file} ${t.tcId}`;
    const usual: Answer = t.result === "invalid" || zero?.(t) ? "refused" : "ok";
    const want = DIFFERENT[id]?.[0] ?? usual;
    if (DIFFERENT[id] && want === usual) throw new Error(`${id} is not different any more`);
    return [{ id, kind, in: input as Record<string, string>, want }];
  }));
}

const aead = (t: Vector) => ({ key: t["key"], iv: t["iv"], aad: t["aad"], msg: t["msg"], ct: `${t["ct"]}${t["tag"]}` });

export function cases(): Case[] {
  return [
    ...["json_web_signature", "json_web_crypto", "json_web_key"].flatMap((file) =>
      collect("jws", file, (t, g) => typeof t["jws"] === "string" ? { token: t["jws"], key: JSON.stringify(g["public"] ?? g["private"]) } : null)),
    // "acceptable" are points that some libraries refuse; FrostKey must refuse those that give an all-zero secret
    ...collect("x25519", "x25519", (t) => ({ secret: t["private"], point: t["public"], out: t["shared"] }), (t) => /^0+$/.test(String(t["shared"]))),
    // only the sizes that FrostKey uses
    ...collect("aes-gcm", "aes_gcm", (t, g) => g["keySize"] === 256 && g["ivSize"] === 96 && g["tagSize"] === 128 ? aead(t) : null),
    ...collect("chacha20-poly1305", "chacha20_poly1305", (t, g) => g["ivSize"] === 96 ? aead(t) : null),
    ...collect("hkdf", "hkdf_sha256", (t) => ({ ikm: t["ikm"], salt: t["salt"], info: t["info"], size: String(t["size"]), out: t["okm"] })),
    ...collect("hmac", "hmac_sha256", (t, g) => g["tagSize"] === 256 ? { key: t["key"], msg: t["msg"], tag: t["tag"] } : null),
    ...collect("ml-kem", "mlkem_768", (t) => ({ seed: t["seed"], ek: t["ek"] ?? "", c: t["c"], out: t["K"] })),
    ...collect("ml-kem", "mlkem_768_encaps", (t) => ({ ek: t["ek"], m: t["m"], c: t["c"], out: t["K"] })),
  ];
}

/** Runs in Node or, passed to page.evaluate, in a page: it may use nothing from outside itself. */
export async function answers({ cases, from }: { cases: Case[]; from: Modules }): Promise<Answer[]> {
  const [core, ageKeys, mlkem, chacha, hkdf, hmac, sha2] = await Promise.all(
    [from.core, from.ageKeys, from.mlkem, from.chacha, from.hkdf, from.hmac, from.sha2].map((url) => import(url)));
  const bytes = (hex: string) => Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));
  const same = (got: ArrayBuffer | Uint8Array, hex: string): Answer =>
    [...new Uint8Array(got)].map((b) => b.toString(16).padStart(2, "0")).join("") === hex ? "ok" : "wrong";

  const one = async ({ kind, in: x }: Case): Promise<Answer> => {
    const b = (name: string) => bytes(x[name]!);
    switch (kind) {
      case "jws": {
        const { valid, weaknesses } = await core.verifyJws(x["token"], x["key"]);
        return !valid ? "refused" : weaknesses.length ? "weak" : "ok";
      }
      case "x25519": return same(await ageKeys.x25519(b("secret"), b("point")), x["out"]!);
      case "aes-gcm": {
        const key = await crypto.subtle.importKey("raw", b("key"), "AES-GCM", false, ["encrypt", "decrypt"]);
        const params = { name: "AES-GCM", iv: b("iv"), additionalData: b("aad") };
        const opened = same(await crypto.subtle.decrypt(params, key, b("ct")), x["msg"]!);
        return opened === "ok" ? same(await crypto.subtle.encrypt(params, key, b("msg")), x["ct"]!) : opened;
      }
      case "chacha20-poly1305": {
        const cipher = () => chacha.chacha20poly1305(b("key"), b("iv"), b("aad"));
        const opened = same(cipher().decrypt(b("ct")), x["msg"]!);
        return opened === "ok" ? same(cipher().encrypt(b("msg")), x["ct"]!) : opened;
      }
      case "hkdf": return same(hkdf.hkdf(sha2.sha256, b("ikm"), b("salt"), b("info"), Number(x["size"])), x["out"]!);
      case "ml-kem": {
        if (x["m"] !== undefined) {
          const { secret, ciphertext } = mlkem.encapsulate(b("ek"), b("m"));
          return same(ciphertext, x["c"]!) === "ok" ? same(secret, x["out"]!) : "wrong";
        }
        const pair = mlkem.keyPair(b("seed"));
        return x["ek"] && same(pair.publicKey, x["ek"]) !== "ok" ? "wrong" : same(mlkem.decapsulate(pair, b("c")), x["out"]!);
      }
      case "hmac": return same(hmac.hmac(sha2.sha256, b("key"), b("msg")), x["tag"]!) === "ok" ? "ok" : "refused";
    }
  };
  const out: Answer[] = [];
  for (const c of cases) out.push(await one(c).catch((): Answer => "refused"));
  return out;
}

/** One line per case that was not answered as it should be. */
export const mistakes = (all: Case[], got: Answer[]): string[] =>
  all.flatMap((c, i) => got[i] === c.want || (got[i] === "refused" && MAY_REFUSE.has(c.id)) ? [] : [`${c.id}: expected ${c.want}, got ${got[i]}`]);
