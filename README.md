<div align="center">

<h1><img src="docs/banner.svg" width="100%" alt="Frostkey Tools"></h1>

**A client-side crypto toolkit. Everything runs on your device, online or offline.**

[![test & deploy](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml/badge.svg)](https://github.com/shizukaprotect/frostkey/actions/workflows/pages.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6?style=flat-square)
![Runtime dependency](https://img.shields.io/badge/runtime%20dependency-%40noble%2Fhashes-8b7bff?style=flat-square)
![License MIT](https://img.shields.io/badge/license-MIT-40c9b4?style=flat-square)
[![secrets](https://github.com/shizukaprotect/frostkey/actions/workflows/secrets.yml/badge.svg)](https://github.com/shizukaprotect/frostkey/actions/workflows/secrets.yml)

### [Open the live app →](https://shizukaprotect.github.io/frostkey/)

[Tools](#tools) · [Screenshots](#screenshots) · [Security model](#security-model) · [Verify what you run](#verify-what-you-run) · [Run locally](#run-locally) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

</div>

## Why FrostKey

- **Nothing leaves your device.** No accounts, no analytics, no CDN. The only network request is an
  optional breach check, and it sends 5 characters of a hash, never the password.
- **Strong defaults.** AES-256-GCM, Argon2id with the OWASP settings, signed-JWT verification.
- **Not locked in.** Files can also be encrypted in the [age](https://age-encryption.org) format and
  opened with the `age` and `rage` command-line tools, and vice versa.
- **Works offline** and installs as an app on desktop and phone.
- **English and Turkish** interface, keyboard accessible, tested in Chromium, Firefox and WebKit on
  every push.

## Tools

Drop any file or text on the start page: FrostKey recognises it, says what is in it and offers the right tool. Installed on
Android, it is also in the share menu.

| Tool | What it does | How |
|---|---|---|
| **Strength** | Rates a password, estimates offline crack time, optional breach check | Pattern-based estimate (like zxcvbn): splits the password into the pieces cracking tools guess first (common passwords, dictionary words, names, years, sequences, separators) at 10¹⁰ guesses/s. Optionally knows your own name, birth year or pet, as a targeted attacker would. Breach check: [Have I Been Pwned](https://haveibeenpwned.com/Passwords) with k-anonymity |
| **Generator** | Random passwords, 8–64 characters | `crypto.getRandomValues` with rejection sampling (no modulo bias) |
| **Passphrase** | Memorable passphrases like `kar-elma-gemi-yıldız` | About 77 bits by default: 6 words from the [EFF Large Wordlist](https://www.eff.org/dice) (7,772 words) or 7 from the 2,113-word Turkish list, or **your own `.txt` word file**. Pick words yourself; they are not counted as random |
| **Random keys** | UUIDs and random keys, up to 25 at once | `crypto.getRandomValues`; UUID versions 4 and 7 (RFC 9562), 128 to 512 bits in hex, Base64 or Base64url |
| **QR code** | Text, links, keys and Wi-Fi networks as a QR code; saves PNG and SVG, prints | ISO/IEC 18004, versions 1 to 40 and all four levels, FrostKey's own code. The parts of a split key can be printed, one page each |
| **Two-step code** | The codes a website asks for after the password, from its secret or `otpauth://` link | TOTP (RFC 6238) and HOTP (RFC 4226) with the browser's HMAC. The secret is never saved |
| **Convert** | Says what a text is and shows it in Base64, Base32, hex and URL encoding, or as a time | A guess by form: strict decoding first, and plain text when in doubt. Points to the right tool for a JWT, key or signature |
| **Read a QR code** | From the camera, a picture or a pasted screenshot | Own reader: finds the code at an angle or in shadow and repairs damage (Reed-Solomon). Shows a link and its host, never opens it |
| **Check a link** | Examines a link, or every link of a message, without opening it | Works offline, so it judges only the address: its real owner, imitations of well-known names, look-alike letters, `@` tricks, invisible characters, links inside links. Makes a copy without tracking tags |
| **Paste Guard** | A [browser extension](extension/README.md) that asks before a pasted password or key reaches a website or AI chat | The same rules and classifier as below, in the page before its own scripts. Sends nothing |
| **Find leaked keys** | Finds passwords, tokens and private keys in a text or file, and makes a copy without them | The 251 content rules and the classifier of [HushHound](https://github.com/shizukaprotect/hushhound), which also scans Git histories, archives and encoded values |
| **Locked page** | Puts a note and a file into one HTML file that opens with a password | AES-256-GCM, key from PBKDF2-SHA-256 with 1,000,000 rounds (built into every browser). The page needs no FrostKey and no network, and forbids itself every request |
| **Read a certificate** | Names, validity, issuer, key and fingerprints of a certificate or chain, with warnings | X.509 (RFC 5280), own parser; signatures checked along the chain with WebCrypto. Knows no list of trusted authorities and no revocation |
| **Check a document** | Macros, scripts, remote templates, DDE, attached files, hidden sheets and text, tracked changes, author | Own readers for ZIP, the old Office container, VBA source, RTF and PDF. Nothing is opened or run. Not a virus scanner |
| **Open a vault** | Reads KeePass and KeePassXC vaults (`.kdbx`): search, copy, two-step codes, attached files, and a report on reused, weak, similar and old passwords | Versions 3 and 4; AES or ChaCha20; Argon2d, Argon2id or AES-KDF; password and key file. Twofish is not supported. Never writes, locks itself after 5 minutes in the background |
| **Send to a device** | Files and texts directly from one device to another in the same network | WebRTC without any server: each device reads the QR code of the other, which carries the fingerprint of its key, so nobody can get in between |
| **Hash** | SHA-1 / 256 / 384 / 512 of text or a file | `crypto.subtle.digest` |
| **Encrypt** | Password-based encryption of text **and files** up to 4 GB | AES-256-GCM, key from **Argon2id** (19 MiB, 2 passes), files in authenticated 1 MiB chunks. Or **age** files: a password (scrypt) or age key pairs (X25519), ChaCha20-Poly1305 |
| **Sign files** | Signs files and checks signatures, makes key pairs | The format of [minisign](https://jedisct1.github.io/minisign/): Ed25519 (the browser's) over BLAKE2b-512. Private keys are files locked with a password (scrypt, 128 MiB) |
| **Clean photos** | Removes place, date, device and attached data from JPEG, PNG, WebP and GIF | Copies only the parts needed to show the picture and drops the rest, without compressing again. Orientation and colour profile stay |
| **Split** | Splits a password or private key into 2-10 parts, of which as many as you choose open it again | A random one-time key shared with Shamir's scheme; the secret locked with it (ChaCha20-Poly1305) travels in every part, so altered or mixed-up parts are refused. Parts are plain text with a checksum |
| **JWT** | Decodes a token, flags risks and **verifies the signature** | HS, RS, PS, ES and EdDSA via WebCrypto; keys as PEM, PKCS#1, JWK, JWKS (by `kid`) or certificate; optional `iss`/`aud` check; warns about weak keys; refuses `alg: none` and algorithm confusion |
| **Key check** | Shows a public key's type, size and fingerprints, and known problems | PEM, PKCS#1, certificate, JWK or JWKS. Finds short RSA keys, bad exponents, ROCA, moduli that are easy to factor, and points off their curve or of tiny order. Passing means no known problem was found, not that the key is safe |
| **Self-test** | Checks FrostKey's cryptography in the browser you use | Published answers (RFC and NIST) for each primitive, and damaged text, `.fkey` and `.age` data that must be refused |

## Screenshots

<p align="center">
  <img src="docs/home.png" width="760" alt="The start page: the menu at the side and the tools in groups">
</p>

<table>
  <tr>
    <td align="center" width="33%"><img src="docs/convert.png" alt="Convert: a text recognised as Base64, with its other encodings"></td>
    <td align="center" width="33%"><img src="docs/qr.png" alt="QR code of the address of FrostKey"></td>
    <td align="center" width="33%"><img src="docs/photo.png" alt="Clean photos: place, date and device removed from two photos"></td>
  </tr>
  <tr>
    <td align="center"><b>Convert</b></td>
    <td align="center"><b>QR code</b></td>
    <td align="center"><b>Clean photos</b></td>
  </tr>
</table>

**Install it:** open the app once and press *Install app* (or *Add to Home Screen* on a phone).
After that it works without a connection.

## Security model

- **Local by default.** The Content-Security-Policy allows one outside host,
  `api.pwnedpasswords.com`, used only when you press *Check breaches*. It receives the first 5 hex
  characters of the password's SHA-1; the match happens on your device.
- **Two runtime dependencies,** both audited, dependency-free and pinned:
  [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) (Argon2id, scrypt, HKDF) and
  [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) (ChaCha20-Poly1305, for age). They
  are copied into `dist/vendor/` at build time, so the site loads nothing from a CDN. Tests check
  Argon2id against the RFC 9106 vectors, age against files made by the age CLI, and tokens, keys and
  ciphers against the attacks collected in [Wycheproof](https://github.com/C2SP/wycheproof), in all three
  browser engines.
- **Argon2id** with OWASP settings (19 MiB, 2 passes, 1 lane), in a Web Worker. Parameters are
  stored in every payload and decryption refuses unsafe values, so a crafted file cannot exhaust
  memory.
- **Files** are encrypted in 1 MiB chunks ([STREAM](https://eprint.iacr.org/2015/189)): reordered,
  swapped or truncated chunks are rejected and nothing is saved until every chunk is verified.
  Over 64 MB the output goes straight to disk: through the File System Access API in Chrome and
  Edge, and as a download streamed by the service worker elsewhere. If anything fails, the partial
  file is discarded.
- **age files** are parsed strictly (header MAC, unpadded base64, a single scrypt stanza). Files
  that ask for more than 2²⁰ scrypt work (1 GiB) are refused. They can also be locked with age keys:
  each public key (`age1…`) gets its own copy of the file key, and only the private keys open it.
  X25519 is the browser's own. SSH keys and plugins are not supported.
- **Quantum-safe age keys** (`age1pq1…`, age 1.3 or newer) add ML-KEM-768 to X25519, so a file recorded today stays closed
  if X25519 falls one day. The ML-KEM code is FrostKey's own (`src/mlkem.ts`) and nobody has audited it; it is checked
  against [Wycheproof](https://github.com/C2SP/wycheproof), the age specification and the age CLI. If it were wrong, X25519 would still protect the file.
- **Split secrets** (`src/shares.ts`): fewer parts than needed say nothing about the one-time key, whatever computer tries. They do
  show how long the secret is. The sharing code is FrostKey's own and unaudited; parts open only in FrostKey.
- **JWT verification** refuses `alg: none`, checking an HS token against a public key (algorithm
  confusion), pasted private keys, tokens that are not strict base64url, Ed25519 keys of tiny order,
  and JWKs whose `use`, `alg` or `key_ops` does not fit. A valid signature comes with a warning if
  the secret is too short or the RSA key is short, has the ROCA flaw or is easy to factor. A
  certificate is used only for its public key: its expiry and issuer are not checked.
- **No framing.** Inside a frame the page refuses to start (clickjacking protection).
- **Updates arrive on the next load.** The service worker uses the network first and its cache
  only when offline.
- **Secrets are dropped in the background.** After 5 minutes in a hidden tab, password and key
  fields are emptied. JavaScript cannot wipe memory itself, and a browser extension with access to
  the page can read anything on it: use a browser profile without extensions for sensitive work.
- **Limits.** The strength meter is an estimate: it only knows the personal facts you type into its optional field. Send an encrypted payload and its password over
  different channels. FrostKey has not had an independent security audit; see
  [SECURITY.md](SECURITY.md) to report a problem.

The full threat model, with the file that implements each guarantee, is in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Reviews are very welcome: see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Verify what you run

A web app is only as trustworthy as the copy the server sends. Each deploy publishes
[`BUILD`](https://shizukaprotect.github.io/frostkey/BUILD) (the commit) and
[`SHA256SUMS`](https://shizukaprotect.github.io/frostkey/SHA256SUMS) (every file), and the build
is reproducible, so you can check that the live site is exactly the open source code:

```sh
git clone https://github.com/shizukaprotect/frostkey && cd frostkey
git checkout "$(curl -s https://shizukaprotect.github.io/frostkey/BUILD)"
npm ci && npm run build && npm run site
npm run verify-live      # compares every live file with your own build
```

For the strongest guarantee, run your own copy: `npm run site` produces the same folder, which works
from any static server and offline.

Every push and pull request is also scanned for leaked keys and tokens, in the files and in the
whole git history, by [hushhound](https://github.com/shizukaprotect/hushhound)
([`secrets.yml`](.github/workflows/secrets.yml)): a medium or high finding fails the build, and
findings appear as annotations on the pull request.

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
npm ci               # dependencies (Node.js >= 24.12)
npm start            # builds, then serves on http://localhost:8000
npm test             # 131 unit tests, straight from the .ts sources
npm run typecheck
npx playwright install chromium && npm run test:e2e   # browser tests (BROWSER=firefox|webkit for the others)
```

<details>
<summary><b>Project layout</b></summary>

```
index.html              UI shell and CSP
src/boot.ts             frame check, then loads the app
src/app.ts              DOM wiring of the older tools
src/ui.ts               helpers that every tool shares
src/home.ts             start page, menu, stars, addresses
src/palette.ts          the window to find a tool
src/theme.ts            light and dark
src/qr.ts               QR codes (qr-ui.ts: the tool, and printing)
src/otp.ts              two-step codes (otp-ui.ts: the tool), base32.ts
src/sign.ts             minisign signatures (sign-ui.ts: the tool)
src/convert.ts          the guess and the encodings (convert-ui.ts: the tool)
src/strip.ts            the photo cleaner (photo-ui.ts: the tool)
src/qr-read.ts          the QR reader (scan-ui.ts: the tool)
src/link.ts             the link check (link-ui.ts: the tool)
src/leak.ts             the search for leaked keys (leak-ui.ts: the tool), rules and classifier from HushHound
src/page.ts             the locked page (page-ui.ts: the tool)
src/cert.ts             the certificate reader (cert-ui.ts: the tool)
src/doc.ts              the document check (doc-ui.ts: the tool), ole.ts and zip.ts: the containers
src/audit.ts            the report on the passwords of a vault
src/vault.ts            KeePass vaults (vault-ui.ts: the tool), streams.ts: ChaCha20 and Salsa20
extension/              Paste Guard, the browser extension (scripts/extension.mjs builds it)
src/any.ts              the box on the start page (any-ui.ts)
src/signal.ts           the handshake as a QR code (send-ui.ts: the tool), transfer.ts, camera.ts
src/random.ts           UUIDs (random-ui.ts: the tool)
src/core.ts             text encryption, generator, strength, JWT, breach check
src/keys.ts             reads public keys and looks for known problems
src/bytes.ts            encoding helpers
src/selftest.ts         the self-test, loaded on first use
src/strength.ts         pattern-based strength estimate
src/files.ts            streaming file encryption (FKF2) and legacy FKF1
src/age.ts              age v1 files
src/age-keys.ts         age key pairs (X25519, X-Wing, Bech32)
src/mlkem.ts            ML-KEM-768 for quantum-safe age keys
src/shares.ts           splits a secret into parts
src/kdf.ts              Argon2id / scrypt / PBKDF2 key derivation
src/kdf-worker.ts       runs Argon2id and scrypt in a Web Worker
src/passphrase.ts       passphrases and word-list parsing
src/wordlists/          built-in English and Turkish lists
src/i18n.ts             English and Turkish strings
sw.js                   service worker (offline cache)
manifest.webmanifest    install metadata
scripts/vendor.mjs      copies runtime dependencies into dist/vendor/
scripts/site.mjs        assembles _site/ with BUILD and SHA256SUMS (used by CI)
scripts/verify-live.mjs compares the live site with a local build
test/                   unit tests (node:test)
test/e2e/               browser tests (Playwright)
test/fixtures/          files made by the age CLI and openssl
test/reference/         independent Argon2 + BLAKE2b to cross-check @noble/hashes
```

</details>

## License

MIT. See [LICENSE](LICENSE). The font, [DM Sans](https://github.com/googlefonts/dm-fonts), is under the
[SIL Open Font License](fonts/OFL-DMSans.txt). The English word list is the
[EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, used under
[CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/) (four hyphenated words removed). The live site also ships
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes) and
[`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) by Paul Miller (MIT), each with its
license file.
