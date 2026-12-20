// Passphrases: several random words from a list, e.g. "kar-elma-gemi-yıldız".
// Strength comes from the list size and the word count: entropy = count × log2(list size).
// Capitalising every word and the separator add no entropy, so they are not counted.
// Words the user picks by hand are not random either: an attacker must assume they are known,
// so only the randomly drawn words count towards the entropy.

import { randomIndex } from "./core.ts";

export const MIN_WORDS_IN_LIST = 64;
export const MAX_WORDS_IN_LIST = 100_000;

export interface ParsedWordlist {
  words: string[];
  /** tokens that were not words, or were too short/long */
  skipped: number;
  /** words that appeared more than once */
  duplicates: number;
}

/**
 * Turn pasted text or a .txt file into a clean word list.
 * Accepts one word per line, words separated by spaces or commas, and diceware lists
 * ("11111 abacus": the dice numbers are ignored). Case is folded with `locale`
 * so "İSTANBUL" and "istanbul" count as one word in Turkish.
 */
export function parseWordlist(text: string, locale = "en"): ParsedWordlist {
  const seen = new Set<string>();
  const words: string[] = [];
  let skipped = 0, duplicates = 0;
  for (const raw of text.split(/[\s,;]+/)) {
    if (!raw) continue;
    if (/^\d+$/.test(raw)) continue; // diceware index
    const w = raw.toLocaleLowerCase(locale).normalize("NFC");
    if (!/^\p{L}[\p{L}\p{M}'-]*$/u.test(w) || w.length < 2 || w.length > 32) { skipped++; continue; }
    if (seen.has(w)) { duplicates++; continue; }
    seen.add(w);
    words.push(w);
    if (words.length > MAX_WORDS_IN_LIST) throw new Error(`lists are limited to ${MAX_WORDS_IN_LIST.toLocaleString("en-US")} words`);
  }
  return { words, skipped, duplicates };
}

export interface PassphraseOptions {
  words: readonly string[];
  count: number;
  separator?: string;
  capitalize?: boolean;
  /** append a random number 0-99 to a random word */
  addNumber?: boolean;
  /** hand-picked words that must appear; they land in random positions and add no entropy */
  include?: readonly string[];
  locale?: string;
}

export interface Passphrase {
  phrase: string;
  entropy: number;
  bitsPerWord: number;
}

export function passphraseEntropy(listSize: number, count: number, addNumber = false, picked = 0): number {
  // a number 0-99 on one of `count` words: log2(100) + log2(count)
  const extra = addNumber ? Math.log2(100) + Math.log2(count) : 0;
  return Math.round(((count - picked) * Math.log2(listSize) + extra) * 10) / 10;
}

export function generatePassphrase(o: PassphraseOptions): Passphrase {
  const { words, count, separator = "-", capitalize = false, addNumber = false, locale = "en", include = [] } = o;
  if (words.length < MIN_WORDS_IN_LIST) throw new Error(`a word list needs at least ${MIN_WORDS_IN_LIST} different words`);
  if (!Number.isInteger(count) || count < 3 || count > 12) throw new Error("use between 3 and 12 words");
  if (include.length > count) throw new Error(`you picked ${include.length} words for a ${count}-word passphrase`);
  // random words first, then the picked ones, then a Fisher-Yates shuffle with the unbiased RNG
  const raw = Array.from({ length: count - include.length }, () => words[randomIndex(words.length)]!);
  raw.push(...include);
  for (let i = raw.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [raw[i], raw[j]] = [raw[j]!, raw[i]!];
  }
  const picked = raw.map((w) => (capitalize ? w.charAt(0).toLocaleUpperCase(locale) + w.slice(1) : w));
  if (addNumber) {
    const i = randomIndex(count);
    picked[i] = `${picked[i]}${randomIndex(100)}`;
  }
  return {
    phrase: picked.join(separator),
    entropy: passphraseEntropy(words.length, count, addNumber, include.length),
    bitsPerWord: Math.round(Math.log2(words.length) * 100) / 100,
  };
}
