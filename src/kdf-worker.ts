// Web Worker that runs Argon2id (from @noble/hashes) off the main thread, so the page stays responsive while a key
// is derived (about a second on a laptop, a few seconds on a phone).
import { argon2id } from "@noble/hashes/argon2.js";

interface Request { id: number; password: Uint8Array; salt: Uint8Array; m: number; t: number; p: number }
type Reply = { id: number; key: Uint8Array } | { id: number; error: string };

const scope = self as unknown as {
  onmessage: ((e: MessageEvent<Request>) => void) | null;
  postMessage(message: Reply, transfer?: Transferable[]): void;
};

scope.onmessage = (e) => {
  const { id, password, salt, m, t, p } = e.data;
  try {
    const key = argon2id(password, salt, { t, m, p, dkLen: 32 });
    password.fill(0);
    scope.postMessage({ id, key }, [key.buffer]);
  } catch (err) {
    scope.postMessage({ id, error: String((err as Error).message ?? err) });
  }
};
