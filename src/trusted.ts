// Trusted Types: the page's CSP sets `require-trusted-types-for 'script'`, so the browser refuses
// a plain string at any DOM sink that can run code (innerHTML, new Worker, serviceWorker.register).
// This one policy is the only way to reach those sinks, and it only lets through:
//   - HTML from the translation tables (static strings written in this repository), and
//   - script URLs on FrostKey's own origin.
// Browsers without Trusted Types get the plain strings and rely on the rest of the CSP.

interface Policy {
  createHTML(input: string): unknown;
  createScriptURL(input: string): unknown;
}
interface TrustedTypesFactory {
  createPolicy(name: string, rules: { createHTML: (s: string) => string; createScriptURL: (s: string) => string }): Policy;
}

const factory = (globalThis as { trustedTypes?: TrustedTypesFactory }).trustedTypes;

const policy: Policy | null = factory
  ? factory.createPolicy("frostkey", {
    createHTML: (s) => s,
    createScriptURL: (s) => {
      const url = new URL(s, document.baseURI);
      if (url.origin !== location.origin) throw new TypeError(`refusing a script from ${url.origin}`);
      return url.href;
    },
  })
  : null;

/** Only for strings from the translation tables in i18n.ts, never for user input. */
export function staticHTML(html: string): string {
  return (policy ? policy.createHTML(html) : html) as string;
}

/** A same-origin script URL for new Worker() or serviceWorker.register(). */
export function scriptURL(url: string | URL): string {
  const s = String(url);
  return (policy ? policy.createScriptURL(s) : s) as string;
}
