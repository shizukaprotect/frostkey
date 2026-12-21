// Pattern-based password strength, in the spirit of zxcvbn: the password is split into the
// cheapest pieces an attacker's tools would guess (dictionary words, names and other pronounceable
// words, years, sequences, repeats, separators) and their costs in bits are added up. The cheapest
// split wins (dynamic programming over the password). Pure functions, no network, no dependency.

/** `personal`: facts about the user (name, birth year…); these match digits too and cost almost nothing. */
export interface Dictionary { name: string; words: ReadonlySet<string>; personal?: boolean }
export type TokenKind = "personal" | "dictionary" | "word" | "year" | "digits" | "sequence" | "repeat" | "separator" | "char";
export interface Token { kind: TokenKind; text: string; bits: number; word?: string }
export interface Estimate { bits: number; tokens: Token[] }

const MAX_LEN = 64; // the rest of a longer password is counted character by character
// An attacker's general wordlist (words in many languages, names, places): about a million entries.
const UNKNOWN_WORD_BITS = Math.log2(1_000_000);
const LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i" };
const KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

const isLetter = (c: string): boolean => /\p{L}/u.test(c);
const isLower = (c: string): boolean => c !== c.toUpperCase() && c === c.toLowerCase();
const isUpper = (c: string): boolean => c !== c.toLowerCase() && c === c.toUpperCase();

function charBits(c: string): number {
  if (/[0-9]/.test(c)) return Math.log2(10);
  if (isLetter(c)) return Math.log2(26);
  return Math.log2(33);
}

/** Bits for how a word is capitalised: none, First, or ALL cost little; anything else costs more. */
function capBits(s: string): number {
  const letters = [...s].filter(isLetter);
  if (letters.every(isLower)) return 0;
  if (letters.every(isUpper) || (isUpper(letters[0]!) && letters.slice(1).every(isLower))) return 1;
  return letters.length; // arbitrary mixed case
}

/** Undo common l33t substitutions; returns the plain word and how many kinds were substituted. */
function unleet(s: string): { plain: string; subs: number } {
  const kinds = new Set<string>();
  let plain = "";
  for (const c of s.toLowerCase()) {
    const r = LEET[c];
    if (r && !isLetter(c)) { kinds.add(c); plain += r; } else plain += c;
  }
  return { plain, subs: kinds.size };
}

/** A letter run that could be a word or a name: has vowels and no long consonant clusters. */
function pronounceable(word: string): boolean {
  const w = word.toLowerCase();
  if (w.length < 3 || !/^\p{L}+$/u.test(w)) return false;
  const vowels = (w.match(/[aeiouıöüâîûäëï]/g) ?? []).length;
  return vowels / w.length >= 0.25 && !/[^aeiouyıöüâîûäëï]{4,}/.test(w);
}

function sequenceLen(s: string): boolean {
  if (s.length < 3) return false;
  const codes = [...s.toLowerCase()].map((c) => c.charCodeAt(0));
  const d = codes[1]! - codes[0]!;
  if (Math.abs(d) === 1 && codes.every((c, i) => i === 0 || c - codes[i - 1]! === d)) return true;
  const low = s.toLowerCase();
  return KEYBOARD_ROWS.some((row) => row.includes(low) || [...row].reverse().join("").includes(low));
}

/** Can `start` / `end` be a word boundary (not in the middle of a letter run, camelCase allowed)? */
function boundary(pw: string, i: number): boolean {
  if (i <= 0 || i >= pw.length) return true;
  const a = pw[i - 1]!, b = pw[i]!;
  if (!isLetter(a) || !isLetter(b)) return true;
  return isLower(a) && isUpper(b); // camelCase: "ShizukaProtect"
}

export function estimate(password: string, dictionaries: readonly Dictionary[] = []): Estimate {
  const pw = [...password].slice(0, MAX_LEN).join("");
  const tail = [...password].slice(MAX_LEN);
  const n = pw.length;
  // best[i]: cheapest way to guess pw[0..i)
  const best: { bits: number; tokens: Token[] }[] = [{ bits: 0, tokens: [] }];
  for (let end = 1; end <= n; end++) {
    let pick: { bits: number; tokens: Token[] } | undefined;
    const offer = (start: number, token: Token): void => {
      const prev = best[start]!;
      const bits = prev.bits + token.bits;
      if (!pick || bits < pick.bits) pick = { bits, tokens: [...prev.tokens, token] };
    };
    for (let start = 0; start < end; start++) {
      const s = pw.slice(start, end);
      if (s.length === 1) {
        const c = s;
        const prevSep = [...best[start]!.tokens].reverse().find((t) => t.kind === "separator");
        if (!/[\p{L}0-9]/u.test(c)) {
          // a separator used again, or ! . ? at the very end, is what people do: cheap to guess
          const bits = prevSep?.text === c ? 1 : end === n && /[!.?]/.test(c) ? 2 : charBits(c);
          offer(start, { kind: "separator", text: c, bits });
        } else offer(start, { kind: "char", text: c, bits: charBits(c) });
        continue;
      }
      if (/^(19[0-9]{2}|20[0-3][0-9])$/.test(s)) offer(start, { kind: "year", text: s, bits: Math.log2(140) });
      if (/^[0-9]+$/.test(s)) offer(start, { kind: "digits", text: s, bits: s.length * Math.log2(10) * (s.length <= 2 ? 1 : 0.9) });
      if (sequenceLen(s)) offer(start, { kind: "sequence", text: s, bits: Math.log2(26) + Math.log2(s.length) + 1 });
      if (s.length >= 3 && [...s].every((c) => c === s[0])) offer(start, { kind: "repeat", text: s, bits: charBits(s[0]!) + Math.log2(s.length) });
      for (const d of dictionaries) {
        // a targeted attacker tries what they know about you first, in any capitalisation
        if (d.personal && s.length >= 2 && d.words.has(s.toLowerCase())) {
          offer(start, { kind: "personal", text: s, word: s.toLowerCase(), bits: Math.log2(Math.max(2, d.words.size)) + capBits(s) });
        }
        if (d.personal && s.length >= 3) {
          const u = unleet(s);
          if (u.subs && d.words.has(u.plain)) offer(start, { kind: "personal", text: s, word: u.plain, bits: Math.log2(Math.max(2, d.words.size)) + capBits(s) + u.subs });
        }
      }
      if (s.length >= 3) {
        const { plain, subs } = unleet(s);
        if (/^\p{L}+$/u.test(plain)) {
          const cap = capBits(s);
          for (const d of dictionaries) {
            if (!d.personal && d.words.has(plain)) {
              offer(start, { kind: "dictionary", text: s, word: plain, bits: Math.log2(d.words.size) + cap + subs });
            }
          }
          // an unknown word must look like one: mostly real letters, at most two l33t swaps,
          // written lower case, Capitalised or ALL CAPS (random mixed case is not a word)
          const letterShare = [...s].filter(isLetter).length / s.length;
          if (boundary(pw, start) && boundary(pw, end) && pronounceable(plain) && letterShare >= 0.7 && subs <= 2 && cap <= 1) {
            offer(start, { kind: "word", text: s, word: plain, bits: UNKNOWN_WORD_BITS + cap + subs });
          }
        }
      }
    }
    best[end] = pick!;
  }
  const result = best[n]!;
  // choosing the template (which kinds of pieces, in which order) costs a little too
  const tokens = [...result.tokens, ...tail.map((c): Token => ({ kind: "char", text: c, bits: charBits(c) }))];
  const bits = result.bits + tail.reduce((a, c) => a + charBits(c), 0) + Math.log2(Math.max(1, result.tokens.length));
  return { bits, tokens };
}
