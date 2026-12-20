<div align="center">

# ❄ FrostKey

**A client-side crypto toolkit. Everything runs on your device, online or offline.**

[**Open the live app →**](https://shizukaprotect.github.io/frostkey/)

[![test & deploy](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml/badge.svg)](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml)
![Runtime dependencies](https://img.shields.io/badge/runtime%20dependency-%40noble%2Fhashes-8b7bff?style=flat-square)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6?style=flat-square)
![License MIT](https://img.shields.io/badge/license-MIT-40c9b4?style=flat-square)

<img src="docs/passphrase.png" width="49%" alt="Passphrase tab: Turkish words and their entropy">
<img src="docs/files.png" width="49%" alt="Encrypt tab: a .fkey file decrypted and verified">

</div>

## Tools

| Tab | What it does | How |
|---|---|---|
| **Strength** | Rates a password and estimates how long an offline attack takes; optional breach check | Character-pool entropy with penalties for common passwords, repeats, sequences and trailing years; 10¹⁰ guesses/s. Breach check: [Have I Been Pwned](https://haveibeenpwned.com/Passwords) with k-anonymity |
| **Generator** | Random passwords, 8–64 characters | `crypto.getRandomValues` + rejection sampling (no modulo bias); at least one character from every chosen set |
| **Passphrase** | Memorable passphrases like `kar-elma-gemi-yıldız` | 3–12 words (7 by default, ~77 bits) from a 2,586-word English or 2,127-word Turkish list (~11.1–11.3 bits per word), or **your own `.txt` word file** (one word per line). Browse the list and **pick words yourself**; they are placed at random positions and, since they are not random, not counted in the entropy |
| **Hash** | SHA-1 / 256 / 384 / 512 of text or a file | `crypto.subtle.digest` |
| **Encrypt** | Password-based encryption of text **and files** (up to 4 GB, in 1 MiB chunks) | AES-256-GCM, key from **Argon2id** (19 MiB, 2 passes), fresh salt and nonces every time |
| **JWT** | Decodes a token, flags risky settings and **verifies the signature** | HS256/384/512, RS*, PS*, ES256/384/512 and EdDSA via WebCrypto; key as PEM, JWK or secret. Refuses `alg: none` and algorithm confusion (an HS token checked against a public key). Warns on missing/expired `exp` and future `nbf` |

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
- **One runtime dependency:** [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) for
  Argon2id (small, dependency-free, independently audited library; version pinned). Everything else
  is the browser's Web Crypto API. At build time the needed files are copied into `dist/vendor/` with
  their licence, so the site loads nothing from a CDN and still works offline. Tests check noble
  against the RFC 9106 vectors and against an independent implementation in `test/reference/`.
- **Key derivation: Argon2id** (via `@noble/hashes`) with the OWASP-recommended settings
  (19 MiB of memory, 2 passes, 1 lane), run in a Web Worker. The algorithm and its parameters are stored in every payload, and
  decryption refuses settings outside safe bounds, so a crafted file cannot exhaust memory or CPU.
- **Text** (`FK2.` + base64): `kdf (9) ‖ salt (16) ‖ iv (12) ‖ AES-256-GCM ciphertext ‖ tag`,
  with the header authenticated as additional data.
- **Files** (`.fkey`, up to 4 GB): read and encrypted in 1 MiB chunks using the
  [STREAM construction](https://eprint.iacr.org/2015/189): every chunk is AES-256-GCM with the
  48-byte header as additional data and a nonce made of a random prefix, the chunk index and a
  last-chunk flag. Reordered chunks, chunks from another file and truncated files are all rejected,
  and nothing is saved until every chunk has been verified. Over 64 MB, desktop Chrome and Edge
  write straight to disk (File System Access API); other browsers keep the result in memory, so
  very large files may fail on phones.
- **Older formats** (`FK1.` text and `FKF1` files, PBKDF2-SHA256) still decrypt.
- **Offline.** A service worker serves the app from the network when online (so fixes arrive on
  the next load) and from its cache when offline. It never touches cross-origin requests.
- **No framing.** GitHub Pages cannot send `frame-ancestors`, so the page checks for itself: inside
  a frame it refuses to start and only offers to open in its own tab (clickjacking).
- **Accessible.** ARIA tabs with full keyboard support, named fields and WCAG AA contrast, checked
  by the browser tests in both languages.
- **Limits.** The strength meter is an estimate, not a guarantee. Share an encrypted payload and its
  password over different channels. FrostKey has not had an independent security audit.

## Run locally

```sh
git clone https://github.com/shizukaprotect/frostkey && cd frostkey
npm install          # @noble/hashes, TypeScript and Playwright
npm start            # builds, then serves on http://localhost:8000
npm test             # 49 unit tests, run straight from the .ts sources (Node.js >= 24.12)
npm run typecheck
npx playwright install chromium && npm run test:e2e   # 16 browser tests
```

## Layout

```
index.html              UI shell and CSP
src/boot.ts             frame check, then loads the app
src/core.ts             text encryption, generator, strength, JWT, breach check (pure functions)
src/files.ts            streaming file encryption (FKF2) and legacy FKF1
src/kdf.ts              Argon2id / PBKDF2 key derivation and its header encoding
src/kdf-worker.ts       runs Argon2id in a Web Worker
scripts/vendor.mjs      copies runtime dependencies into dist/vendor/ at build time
src/passphrase.ts       passphrases and word-list parsing
src/wordlists/          built-in English and Turkish lists
src/i18n.ts             English and Turkish strings
src/app.ts              DOM wiring
sw.js                   service worker (offline cache)
manifest.webmanifest    install metadata
test/                   node:test unit suites
test/e2e/               Playwright browser tests
test/reference/         independent Argon2 + BLAKE2b used to cross-check @noble/hashes
```

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version.

## License

MIT. See [LICENSE](LICENSE).
