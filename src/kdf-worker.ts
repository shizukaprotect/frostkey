// Web Worker that runs Argon2id and scrypt (from @noble/hashes) off the main thread, so the page stays responsive
// while a key is derived (about a second on a laptop, a few seconds on a phone).
import { argon2id } from "@noble/hashes/argon2.js";
import { scryptSync } from "./kdf.ts";

type Request =
  | { id: number; kind?: "argon2"; password: Uint8Array; salt: Uint8Array; m: number; t: number; p: number }
  | { id: number; kind: "scrypt"; password: Uint8Array; salt: Uint8Array; logN: number; length: number };
type Reply = { id: number; key: Uint8Array } | { id: number; error: string };

const scope = self as unknown as {
  onmessage: ((e: MessageEvent<Request>) => void) | null;
  postMessage(message: Reply, transfer?: Transferable[]): void;
};

scope.onmessage = (e) => {
  const req = e.data;
  const { id, password, salt } = req;
  try {
    const key = req.kind === "scrypt"
      ? scryptSync(password, salt, req.logN, req.length)
      : argon2id(password, salt, { t: req.t, m: req.m, p: req.p, dkLen: 32 });
    password.fill(0);
    scope.postMessage({ id, key }, [key.buffer]);
  } catch (err) {
    scope.postMessage({ id, error: String((err as Error).message ?? err) });
  }
};
