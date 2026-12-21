<div align="center">

# ❄ FrostKey

**A client-side crypto toolkit. Everything runs on your device, online or offline.**

[![test & deploy](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml/badge.svg)](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6?style=flat-square)
![Runtime dependency](https://img.shields.io/badge/runtime%20dependency-%40noble%2Fhashes-8b7bff?style=flat-square)
![License MIT](https://img.shields.io/badge/license-MIT-40c9b4?style=flat-square)

### [Open the live app →](https://shizukaprotect.github.io/frostkey/)

[Tools](#tools) · [Screenshots](#screenshots) · [Security model](#security-model) · [Run locally](#run-locally) · [Changelog](CHANGELOG.md)

</div>

## Why FrostKey

- **Nothing leaves your device.** No accounts, no analytics, no CDN. The only network request is an
  optional breach check, and it sends 5 characters of a hash, never the password.
- **Strong defaults.** AES-256-GCM, Argon2id with the OWASP settings, signed-JWT verification.
- **Works offline** and installs as an app on desktop and phone.
- **English and Turkish** interface, keyboard accessible, tested in a real browser on every push.

## Tools

| Tab | What it does | How |
|---|---|---|
| **Strength** | Rates a password, estimates offline crack time, optional breach check | Character-pool entropy with penalties for common passwords, repeats, sequences and years; 10¹⁰ guesses/s. Breach check: [Have I Been Pwned](https://haveibeenpwned.com/Passwords) with k-anonymity |
| **Generator** | Random passwords, 8–64 characters | `crypto.getRandomValues` with rejection sampling (no modulo bias) |
| **Passphrase** | Memorable passphrases like `kar-elma-gemi-yıldız` | 7 words by default (~77 bits) from a 2,586-word English or 2,127-word Turkish list, or **your own `.txt` word file**. Pick words yourself; they are not counted as random |
| **Hash** | SHA-1 / 256 / 384 / 512 of text or a file | `crypto.subtle.digest` |
| **Encrypt** | Password-based encryption of text **and files** up to 4 GB | AES-256-GCM, key from **Argon2id** (19 MiB, 2 passes), files in authenticated 1 MiB chunks |
| **JWT** | Decodes a token, flags risks and **verifies the signature** | HS, RS, PS, ES and EdDSA via WebCrypto; refuses `alg: none` and algorithm confusion |

## Screenshots

<p align="center">
  <img src="docs/strength.png" width="760" alt="Strength tab: a 128-bit password rated very strong, with the breach check below">
</p>

<table>
  <tr>
    <td align="center" width="33%"><img src="docs/passphrase.png" alt="Passphrase tab in Turkish: seven words from the Turkish list, one picked by hand"></td>
    <td align="center" width="33%"><img src="docs/files.png" alt="Encrypt tab: a .fkey file decrypted and verified"></td>
    <td align="center" width="33%"><img src="docs/jwt.png" alt="JWT tab: an HS256 token with a valid signature"></td>
  </tr>
  <tr>
    <td align="center"><b>Passphrase</b><br><sub>Turkish interface and word list</sub></td>
    <td align="center"><b>File encryption</b><br><sub>Decrypted and verified</sub></td>
    <td align="center"><b>JWT</b><br><sub>Signature checked with the secret</sub></td>
  </tr>
</table>

**Install it:** open the app once and press *Install app* (or *Add to Home Screen* on a phone).
After that it works without a connection.

## Security model

- **Local by default.** The Content-Security-Policy allows one outside host,
  `api.pwnedpasswords.com`, used only when you press *Check breaches*. It receives the first 5 hex
  characters of the password's SHA-1; the match happens on your device.
- **One runtime dependency:** [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) for
  Argon2id (audited, dependency-free, pinned). It is copied into `dist/vendor/` at build time, so the
  site loads nothing from a CDN. Tests check it against the RFC 9106 vectors and an independent
  implementation.
- **Argon2id** with OWASP settings (19 MiB, 2 passes, 1 lane), in a Web Worker. Parameters are
  stored in every payload and decryption refuses unsafe values, so a crafted file cannot exhaust
  memory.
- **Files** are encrypted in 1 MiB chunks ([STREAM](https://eprint.iacr.org/2015/189)): reordered,
  swapped or truncated chunks are rejected and nothing is saved until every chunk is verified.
  Over 64 MB, desktop Chrome and Edge write straight to disk; other browsers keep the result in
  memory, so very large files may fail on phones.
- **JWT verification** refuses `alg: none`, checking an HS token against a public key (algorithm
  confusion) and pasted private keys.
- **No framing.** Inside a frame the page refuses to start (clickjacking protection).
- **Updates arrive on the next load.** The service worker uses the network first and its cache
  only when offline.
- **Limits.** The strength meter is an estimate. Send an encrypted payload and its password over
  different channels. FrostKey has not had an independent security audit; see
  [SECURITY.md](SECURITY.md) to report a problem.

<details>
<summary><b>Formats</b></summary>

- **Text** (`FK2.` + base64): `kdf (9) ‖ salt (16) ‖ iv (12) ‖ AES-256-GCM ciphertext ‖ tag`,
  with the header authenticated as additional data.
- **Files** (`.fkey`, FKF2): a 48-byte header (`FKF2`, KDF settings, salt, nonce prefix, chunk
  size), then a 256-byte metadata chunk with the original name and size, then 1 MiB chunks. Each
  chunk is AES-256-GCM with the header as additional data and a nonce made of the prefix, the chunk
  index and a last-chunk flag.
- **Older formats** (`FK1.` text and `FKF1` files, PBKDF2-SHA256) still decrypt.

</details>

## Run locally

```sh
git clone https://github.com/shizukaprotect/frostkey && cd frostkey
npm ci               # @noble/hashes, TypeScript and Playwright (Node.js >= 24.12)
npm start            # builds, then serves on http://localhost:8000
npm test             # 49 unit tests, straight from the .ts sources
npm run typecheck
npx playwright install chromium && npm run test:e2e   # 16 browser tests
```

<details>
<summary><b>Project layout</b></summary>

```
index.html              UI shell and CSP
src/boot.ts             frame check, then loads the app
src/app.ts              DOM wiring
src/core.ts             text encryption, generator, strength, JWT, breach check
src/files.ts            streaming file encryption (FKF2) and legacy FKF1
src/kdf.ts              Argon2id / PBKDF2 key derivation
src/kdf-worker.ts       runs Argon2id in a Web Worker
src/passphrase.ts       passphrases and word-list parsing
src/wordlists/          built-in English and Turkish lists
src/i18n.ts             English and Turkish strings
sw.js                   service worker (offline cache)
manifest.webmanifest    install metadata
scripts/vendor.mjs      copies runtime dependencies into dist/vendor/
test/                   unit tests (node:test)
test/e2e/               browser tests (Playwright)
test/reference/         independent Argon2 + BLAKE2b to cross-check @noble/hashes
```

</details>

## License

MIT. See [LICENSE](LICENSE).
