import { test } from "node:test";
import assert from "node:assert/strict";
import { SELF_CHECKS, runCheck, type Outcome, type SelfCheck } from "../src/selftest.ts";
import { useArgon2 } from "../src/kdf.ts";
import { argon2id } from "@noble/hashes/argon2.js";

const label = (c: SelfCheck): string => `${c.group}/${c.name ?? c.check}`;
async function runAll(only: (c: SelfCheck) => boolean = () => true): Promise<Record<string, Outcome>> {
  const out: Record<string, Outcome> = {};
  for (const c of SELF_CHECKS) if (only(c)) out[label(c)] = await runCheck(c);
  return out;
}
/** Swaps one Web Crypto method while `fn` runs. */
async function broken<K extends "decrypt" | "verify" | "digest" | "importKey">(name: K, replacement: (real: SubtleCrypto[K]) => unknown, fn: () => Promise<void>): Promise<void> {
  const real = crypto.subtle[name].bind(crypto.subtle) as SubtleCrypto[K];
  Object.defineProperty(crypto.subtle, name, { value: replacement(real), configurable: true });
  try { await fn(); } finally { delete (crypto.subtle as unknown as Record<string, unknown>)[name]; }
}

test("the self-test passes here, covers every format and has one label per check", async () => {
  const all = await runAll();
  assert.deepEqual(Object.entries(all).filter(([, o]) => o.state !== "pass"), []);
  assert.equal(Object.keys(all).length, SELF_CHECKS.length);
  for (const f of ["text", "file", "age"]) for (const c of ["open", "password", "flip", "cut"]) assert.ok(all[`${f}/${c}`], `${f}/${c}`);
});

test("it notices a browser whose AES-GCM does not check the tag", async () => {
  await broken("decrypt", (real) => async (...args: Parameters<SubtleCrypto["decrypt"]>) => real(...args).catch(() => new ArrayBuffer(300)), async () => {
    const r = await runAll((c) => c.name === "AES-256-GCM" || c.group === "text" || c.group === "file");
    assert.equal(r["primitives/AES-256-GCM"]!.state, "fail");
    for (const k of ["text/password", "text/flip", "text/cut", "file/flip", "file/chunks"]) assert.equal(r[k]!.state, "fail", k);
    assert.deepEqual([r["text/flip"]!.reason, r["text/flip"]!.detail], ["accepted", "memory"]);
  });
});

test("it notices signatures that are always, or never, valid", async () => {
  const signatures = (c: SelfCheck): boolean => /^(RS|PS|ES|EdDSA|HMAC)/.test(c.name ?? "");
  for (const answer of [true, false]) {
    await broken("verify", () => async () => answer, async () => {
      const r = await runAll((c) => signatures(c) && !c.name!.startsWith("HMAC"));
      assert.equal(Object.keys(r).length, 6);
      for (const [k, o] of Object.entries(r)) assert.deepEqual([o.state, o.reason], ["fail", answer ? "accepted" : "wrong"], k);
    });
  }
});

test("it notices a wrong digest and a worker that derives another key", async () => {
  await broken("digest", (real) => async (_: string, d: BufferSource) => real("SHA-256", d), async () => {
    const r = await runAll((c) => /^SHA/.test(c.name ?? ""));
    assert.deepEqual(Object.values(r).map((o) => o.state), ["fail", "pass", "fail", "fail"]);
  });
  const argon: Parameters<typeof useArgon2>[0] = async (p, s, o) => argon2id(p, s, { ...o, dkLen: 32 });
  useArgon2(async (p, s, o) => argon(p, s, { ...o, t: o.t + 1 }));
  try {
    assert.deepEqual((await runAll((c) => c.name === "Argon2id"))["primitives/Argon2id"], { state: "fail", reason: "wrong", detail: "worker" });
  } finally {
    useArgon2(argon);
  }
});

test("a missing algorithm is not a failure, but an unexpected error is", async () => {
  const ed = (c: SelfCheck): boolean => c.name === "EdDSA (Ed25519)";
  await broken("importKey", () => async () => { throw new DOMException("no", "NotSupportedError"); }, async () => {
    assert.deepEqual(Object.values(await runAll(ed)), [{ state: "unsupported" }]);
  });
  await broken("importKey", () => async () => { throw new TypeError("oops"); }, async () => {
    assert.deepEqual(Object.values(await runAll(ed)), [{ state: "fail", reason: "error", detail: "oops" }]);
  });
});
