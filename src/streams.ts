// Two stream ciphers that Web Crypto does not have: ChaCha20 (RFC 8439) and Salsa20 (Bernstein, 2005). They carry no
// checksum; whoever uses them has to check the data some other way.
const rotl = (x: number, n: number): number => (x << n) | (x >>> (32 - n));
const word = (b: Uint8Array, i: number): number => b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24);
const CONSTANT = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

function chachaRound(x: Int32Array, a: number, b: number, c: number, d: number): void {
  x[a] = x[a]! + x[b]!; x[d] = rotl(x[d]! ^ x[a]!, 16);
  x[c] = x[c]! + x[d]!; x[b] = rotl(x[b]! ^ x[c]!, 12);
  x[a] = x[a]! + x[b]!; x[d] = rotl(x[d]! ^ x[a]!, 8);
  x[c] = x[c]! + x[d]!; x[b] = rotl(x[b]! ^ x[c]!, 7);
}
function salsaRound(x: Int32Array, a: number, b: number, c: number, d: number): void {
  x[b]! ^= rotl(x[a]! + x[d]!, 7);
  x[c]! ^= rotl(x[b]! + x[a]!, 9);
  x[d]! ^= rotl(x[c]! + x[b]!, 13);
  x[a]! ^= rotl(x[d]! + x[c]!, 18);
}
const COLUMNS = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]] as const;
const SALSA = [[0, 4, 8, 12], [5, 9, 13, 1], [10, 14, 2, 6], [15, 3, 7, 11], [0, 1, 2, 3], [5, 6, 7, 4], [10, 11, 8, 9], [15, 12, 13, 14]] as const;

/** A cipher that goes on where it stopped: each call takes the next bytes of the key stream. */
export function streamCipher(kind: "chacha20" | "salsa20", key: Uint8Array, nonce: Uint8Array): (data: Uint8Array) => Uint8Array<ArrayBuffer> {
  if (key.length !== 32 || nonce.length !== (kind === "chacha20" ? 12 : 8)) throw new RangeError("wrong length");
  const k = Array.from({ length: 8 }, (_, i) => word(key, 4 * i)), state = new Int32Array(16), x = new Int32Array(16), block = new Uint8Array(64);
  const [c0, c1, c2, c3] = CONSTANT as [number, number, number, number];
  if (kind === "chacha20") state.set([c0, c1, c2, c3, ...k, 0, word(nonce, 0), word(nonce, 4), word(nonce, 8)]);
  else state.set([c0, k[0]!, k[1]!, k[2]!, k[3]!, c1, word(nonce, 0), word(nonce, 4), 0, 0, c2, k[4]!, k[5]!, k[6]!, k[7]!, c3]);
  const counter = kind === "chacha20" ? 12 : 8, round = kind === "chacha20" ? chachaRound : salsaRound, order = kind === "chacha20" ? COLUMNS : SALSA;
  let used = 64;
  return (data) => {
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) {
      if (used === 64) {
        x.set(state);
        for (let r = 0; r < 10; r++) for (const [a, b, c, d] of order) round(x, a, b, c, d);
        for (let j = 0; j < 16; j++) { const v = x[j]! + state[j]!; block[4 * j] = v; block[4 * j + 1] = v >> 8; block[4 * j + 2] = v >> 16; block[4 * j + 3] = v >> 24; }
        state[counter]!++;
        if (state[counter] === 0 && kind === "salsa20") state[9]!++;
        used = 0;
      }
      out[i] = data[i]! ^ block[used++]!;
    }
    return out;
  };
}
