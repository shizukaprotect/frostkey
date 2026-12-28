// A report on the passwords of an open vault: the same one twice, easy to guess, old. Worked out here, asked of nobody.
import { analyzePassword, type Dictionary } from "./core.ts";
import type { VaultEntry } from "./vault.ts";

export type Issue = "reused" | "weak" | "similar" | "old" | "expired" | "plain";
export const ISSUES: Issue[] = ["reused", "weak", "similar", "expired", "plain", "old"];
export interface Audit { checked: number; good: number; issues: Map<VaultEntry, Issue[]>; count: Record<Issue, number> }
const YEARS = 5 * 365.25 * 86_400_000;

/** What stays of a password without the usual small changes: Kar2024! and kar2025 become the same. */
export function stem(password: string): string {
  const s = password.toLowerCase().normalize("NFKD").replace(/\p{M}/gu, "").replace(/^[^\p{L}]+|[^\p{L}]+$/gu, "");
  return [...s].length >= 6 ? s : "";
}
export async function audit(entries: VaultEntry[], dictionaries: readonly Dictionary[] = [], now = Date.now(), pause?: () => Promise<void>): Promise<Audit> {
  const all = entries.filter((e) => !e.binned && e.password), own = all.filter((e) => !e.linked);
  const same = new Map<string, number>(), stems = new Map<string, Set<string>>();
  for (const e of own) {
    same.set(e.password, (same.get(e.password) ?? 0) + 1);
    const s = stem(e.password);
    if (s) stems.set(s, (stems.get(s) ?? new Set()).add(e.password));
  }
  const issues = new Map<VaultEntry, Issue[]>(), count: Audit["count"] = { reused: 0, weak: 0, similar: 0, old: 0, expired: 0, plain: 0 }, weak = new Map<string, boolean>();
  let done = 0;
  for (const e of all) {
    const list: Issue[] = [];
    if (!e.linked && same.get(e.password)! > 1) list.push("reused");
    if (!weak.has(e.password)) {
      weak.set(e.password, analyzePassword(e.password, dictionaries).score < 2);
      if (++done % 50 === 0) await pause?.();
    }
    // four digits are a PIN, not a password that somebody chose badly
    if (weak.get(e.password) && !/^\d{4,6}$/.test(e.password)) list.push("weak");
    if (!e.linked && (stems.get(stem(e.password))?.size ?? 0) > 1) list.push("similar");
    if (e.expired) list.push("expired");
    if (/^http:\/\//i.test(e.url) && !/^http:\/\/(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[|[^./]+(\/|:|$))/i.test(e.url)) list.push("plain");
    if (e.since !== null && now - e.since > YEARS) list.push("old");
    if (list.length) issues.set(e, list);
    for (const i of list) count[i]++;
  }
  // age alone does not make a good password bad
  const good = all.filter((e) => !(issues.get(e) ?? []).some((i) => i !== "old")).length;
  return { checked: all.length, good, issues, count };
}
