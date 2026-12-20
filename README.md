<div align="center">

# ❄ FrostKey

**A client-side crypto toolkit. Everything runs on your device, online or offline.**

[**Open the live app →**](https://shizukaprotect.github.io/frostkey/)

[![test & deploy](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml/badge.svg)](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml)
![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-0-8b7bff?style=flat-square)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6?style=flat-square)
![License MIT](https://img.shields.io/badge/license-MIT-40c9b4?style=flat-square)

<img src="docs/passphrase.png" width="49%" alt="Passphrase tab: six Turkish words, 72 bits of entropy">
<img src="docs/files.png" width="49%" alt="Encrypt tab: a .fkey file decrypted and verified">

</div>

## Tools

| Tab | What it does | How |
|---|---|---|
| **Strength** | Rates a password and estimates how long an offline attack takes; optional breach check | Character-pool entropy with penalties for common passwords, repeats, sequences and trailing years; 10¹⁰ guesses/s. Breach check: [Have I Been Pwned](https://haveibeenpwned.com/Passwords) with k-anonymity |
| **Generator** | Random passwords, 8–64 characters | `crypto.getRandomValues` + rejection sampling (no modulo bias); at least one character from every chosen set |
| **Passphrase** | Memorable passphrases like `kar-elma-gemi-yıldız` | 3–12 words from a 2,586-word English or 2,127-word Turkish list (~11.1–11.3 bits per word), or **your own `.txt` word file** (one word per line). Browse the list and **pick words yourself**; they are placed at random positions and, since they are not random, not counted in the entropy |
| **Hash** | SHA-1 / 256 / 384 / 512 of text or a file | `crypto.subtle.digest` |
| **Encrypt** | Password-based encryption of text **and files** (up to 256 MB) | AES-256-GCM, key from PBKDF2-HMAC-SHA256 with 600,000 iterations, fresh salt and IV every time |
| **JWT** | Decodes a token and flags risky settings | Warns on `alg: none`, HMAC algorithms, missing/expired `exp`, future `nbf`. It does **not** verify signatures. |

The interface is available in **English and Turkish** (switch in the header).

<img src="docs/turkish.png" width="260" alt="FrostKey in Turkish on a phone: a passphrase from the Turkish word list">

FrostKey is also an **installable app**: open it once, press *Install app* (or *Add to Home Screen*)
and it works without a connection.

## Security model

- **Local by default.** The Content-Security-Policy allows exactly one outside host,
  `api.pwnedpasswords.com`, for the breach check. That request is made only when you press
  *Check breaches*, and it carries just the first 5 hex characters of the password's SHA-1;
  the comparison happens on your device and responses are padded. Nothing else can leave the page:
  no third-party scripts, fonts or analytics.
- **No runtime dependencies.** Only the browser's Web Crypto API. TypeScript is a build-time tool.
- **Text payloads** (`FK1.` + base64): `salt (16) ‖ iv (12) ‖ ciphertext ‖ GCM tag (16)`.
- **Files** (`.fkey`): `"FKF1" ‖ PBKDF2 iterations u32 ‖ salt (16) ‖ iv (12) ‖ ciphertext ‖ tag`.
  The header is authenticated as GCM additional data, the original file name is stored inside the
  ciphertext, and iteration counts outside 100k–10M are refused so a crafted file cannot hang the tab.
- A wrong password and any modification are both rejected by the GCM tag.
- **Offline.** A service worker caches the app shell and never touches cross-origin requests.
- **Limits.** The strength meter is an estimate, not a guarantee. Share an encrypted payload and its
  password over different channels. FrostKey has not had an independent security audit.

## Run locally

```sh
git clone https://github.com/shizukaprotect/frostkey && cd frostkey
npm install          # TypeScript only
npm start            # builds, then serves on http://localhost:8000
npm test             # 25 unit tests, run straight from the .ts sources (Node.js >= 22.6)
npm run typecheck
npx playwright install chromium && npm run test:e2e   # 9 browser tests
```

## Layout

```
index.html              UI shell and CSP
src/core.ts             crypto, generator, strength, JWT, files, breach check (pure functions)
src/passphrase.ts       passphrases and word-list parsing
src/wordlists/          built-in English and Turkish lists
src/i18n.ts             English and Turkish strings
src/app.ts              DOM wiring
sw.js                   service worker (offline cache)
manifest.webmanifest    install metadata
test/                   node:test unit suites
test/e2e/               Playwright browser tests
```

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version.

## License

MIT. See [LICENSE](LICENSE).
