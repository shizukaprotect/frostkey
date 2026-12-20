<div align="center">

# ❄ FrostKey

**A client-side crypto toolkit. Everything runs in your browser; nothing is sent anywhere.**

[**Open the live app →**](https://shizukaprotect.github.io/frostkey/)

[![test & deploy](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml/badge.svg)](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml)
![No dependencies](https://img.shields.io/badge/dependencies-0-8b7bff?style=flat-square)
![License MIT](https://img.shields.io/badge/license-MIT-40c9b4?style=flat-square)

<img src="docs/encrypt.png" width="49%" alt="Encrypt tab: an FK1 payload decrypted back to its text">
<img src="docs/strength.png" width="49%" alt="Strength tab: entropy, rating and crack time of a password">

</div>

## Tools

| Tab | What it does | How |
|---|---|---|
| **Strength** | Rates a password and estimates how long an offline attack takes | Character-pool entropy with penalties for common passwords, repeats, keyboard/number sequences and trailing years; 10¹⁰ guesses/s |
| **Generator** | Random passwords, 8–64 characters | `crypto.getRandomValues` + rejection sampling (no modulo bias); at least one character from every chosen set |
| **Hash** | SHA-1 / 256 / 384 / 512 of text or a file | `crypto.subtle.digest` |
| **Encrypt** | Password-based text encryption | AES-256-GCM, key from PBKDF2-HMAC-SHA256 with 600,000 iterations, fresh 16-byte salt and 12-byte IV per message |
| **JWT** | Decodes a token and flags risky settings | Warns on `alg: none`, HMAC algorithms, missing/expired `exp`, future `nbf`. It does **not** verify signatures. |

## Security model

- **No network.** The page ships a Content-Security-Policy with `connect-src 'none'`, so even a
  bug could not send your data anywhere. There are no third-party scripts, fonts or analytics.
- **No dependencies.** Only the browser's Web Crypto API. The whole app is three small files.
- **Payload format** (`FK1.` + base64): `salt (16) ‖ iv (12) ‖ ciphertext ‖ GCM tag (16)`.
  A wrong password and a modified payload are both rejected by the GCM tag.
- **Limits.** The strength meter is an estimate, not a guarantee. Share an encrypted payload and its
  password over different channels.

## Run locally

```sh
git clone https://github.com/shizukaprotect/frostkey && cd frostkey
python3 -m http.server 8000     # then open http://localhost:8000
npm test                        # Node.js >= 20, no install step
```

ES modules need a web server, so opening `index.html` straight from disk will not work.

## Layout

```
index.html        UI shell and CSP
src/core.js       crypto and analysis, pure functions (shared by the browser and the tests)
src/app.js        DOM wiring
src/style.css     styles
test/             node:test suite
```

## License

MIT. See [LICENSE](LICENSE).
