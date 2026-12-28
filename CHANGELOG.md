# Changelog

## [Unreleased]

## [1.26.0] — 2026-12-28

### Added
- **Paste Guard**, a browser extension: asks before a pasted password or key reaches a website or AI chat, and can black it out.
  Uses the rules and classifier of HushHound, sends nothing. Download in *Find leaked keys*.

## [1.25.0] — 2026-12-28

### Added
- **Send to a device.** Files and texts go directly from one device to another in the same network. The devices read each
  other's QR code; there is no server in between.

## [1.24.0] — 2026-12-28

### Added
- **Report on a vault.** *Open a vault* counts passwords that are used twice, weak, nearly the same, expired or old, and
  filters the list by them. Nothing is sent anywhere.

## [1.23.0] — 2026-12-28

### Added
- **Drop it here.** The start page takes any file or text, says what it is and what is in it (place in a photo, macros in a
  document, a suspicious link behind a QR code, a leaked key), and offers the tool for it.
- **Share with FrostKey.** On Android, with FrostKey installed: photos, files, links and texts from the share menu.

## [1.22.0] — 2026-12-28

### Added
- **Open a vault.** Reads KeePass vaults (.kdbx, versions 3 and 4) with password and key file: search, copy, two-step codes,
  attached files. Nothing is changed or saved.

## [1.21.0] — 2026-12-28

### Added
- **Check a document** (Word, Excel, PowerPoint, OpenDocument, RTF, PDF): macros and scripts, parts loaded from elsewhere,
  attached files, hidden content, and who wrote it.

## [1.20.0] — 2026-12-28

### Added
- **Read a certificate** or a whole chain: names, validity, issuer, key and fingerprints, with warnings for what is wrong,
  and a check of the signatures and of the host name.

## [1.19.0] — 2026-12-28

### Added
- **Locked page.** Puts a note and a file into one HTML file that opens with a password in any browser, without FrostKey.

## [1.18.0] — 2026-12-28

### Added
- **Find leaked keys** in a text or file before you share it, with the 251 content rules and the classifier of HushHound,
  and make a copy with the findings blacked out.

## [1.17.0] — 2026-12-28

### Added
- **Check a link**, or all links of a message: who owns the address, imitated names, look-alike letters, hidden characters,
  links inside links, and a copy without tracking tags. Works offline.

## [1.16.0] — 2026-12-28

### Added
- **Read a QR code** with the camera, from a picture file or a pasted screenshot. Links are shown, not opened.

## [1.15.0] — 2026-12-28

### Added
- **Clean photos.** Removes place, date, device and attached data from JPEG, PNG, WebP and GIF, without a loss of quality.

## [1.14.0] — 2026-12-28

### Added
- **Convert.** Guesses what a text is; Base64, Base32, hex, URL encoding and times.

## [1.13.0] — 2026-12-28

### Added
- **Sign files.** Signs files, checks signatures and makes key pairs, in the format of minisign.

## [1.12.0] — 2026-12-28

### Added
- **Two-step code.** Shows the current and the next code for the secret or `otpauth://` link of a website, makes new secrets
  and a QR code for an authenticator app. The secret is not saved.

## [1.11.0] — 2026-12-28

### Added
- **QR codes** for text, links, keys and Wi-Fi networks, to save as PNG or SVG or to print. The parts of a split key have a
  *QR code* button and can be printed, one page per part.

## [1.10.0] — 2026-12-28

### Added
- **Start page and menu.** Every tool is in a menu at the side and on the start page, in groups, with stars for the ones
  used most. Every tool has its own address, and the Back button works.
- **Find a tool** (`Ctrl+K` or `/`): a window that searches names and descriptions, whatever accents or Turkish letters are typed.
- **Light and dark**, as the system says or by a button.
- **Random keys.** UUIDs (versions 4 and 7) and 128 to 512 random bits in hex, Base64 or Base64url.

### Changed
- **New interface.** The font, DM Sans, comes with the app (SIL Open Font License).
- New logo: a snowflake whose arms are the tools of a pocket knife, in the app, its icons and the README.

## [1.9.0] — 2026-12-28

### Added
- **Split tab.** Splits a password or a private key into up to 10 parts to give to people you trust or keep in
  different places; any number of them that you choose, such as 3 of 5, open it again. Parts that were altered,
  mistyped or belong to another secret are refused.
- **age key pairs.** `.age` files can be locked with public keys (`age1…`, one per line) instead of a
  password, and opened with the private key or its key file. *Create a key pair* saves the private key
  as a file that `age` and `rage` read too. SSH keys and age plugins are not supported.
- **Quantum-safe age keys** (`age1pq1…`), as in age 1.3: X25519 and ML-KEM-768 together. They can be created, locked
  with and opened. Older age keys stay the default, and the two kinds cannot be mixed in one file.
- **Key check tab.** Paste a public key (PEM, PKCS#1, certificate, JWK or JWKS) to see its type, size
  and fingerprints (RFC 7638 thumbprint, SHA-256 of the SPKI) and known problems: short RSA keys, bad
  exponents, ROCA, a modulus with a small factor, two equal or very close primes, points that are off
  their curve or of tiny order, and an `alg`, `use` or `key_ops` that does not fit. Private keys are
  refused. Passing means that no known problem was found, not that a key is safe.
- **Self-test tab.** Checks every primitive against published answers (RFC and NIST) in the browser
  you use, and that wrong passwords and damaged text, `.fkey` and `.age` files are refused.
- Tests that change every byte and cut at every length of encrypted text and files.
- Tests against Wycheproof, a collection of forged tokens, keys and ciphertexts, in Node and in Chromium,
  Firefox and WebKit.

### Changed
- **Keyboard.** Hashes and key fingerprints have a *Copy* button; before, only a click on the text
  copied them. The focus stays where it was after starting the self-test, a breach check or a file,
  and after picking a word, and it follows the steps of the passphrase tab. Checkboxes, sliders and
  file fields show the focus. Alt+Left on a tab goes back in the browser again.
- **Screen readers.** Errors are tied to their field. The strength rating, problems of a pasted
  token, search results and copying are announced, once and after you stop typing; the percentage of
  a file is shown but no longer read out at every step. Word lists are marked with their language,
  the character sets have names, and hash tables have row headers.
- **Small screens, zoom and contrast.** No sideways scrolling at 320 px after copying a password,
  buttons are at least 24 px high, placeholders reach 4.5:1, a tab opened by its link is scrolled into
  view, and high-contrast modes show the selected tab.

### Security
- **JWT, Ed25519:** a public key of tiny order is refused. With such a key, anyone could write a
  signature that passed as valid.
- **JWT, RSA:** a valid signature comes with a warning if the key's modulus is easy to factor.
- **JWK:** a key with any private member (`p`, `q`, `dp`…) is refused as private, not only one with `d`.
- **Altered encrypted text is refused:** a payload with extra text after another dot or with stray bits
  in its last character used to decrypt, to the right text. Line breaks and spaces added by a mail
  program, and a closing `=` lost in copying, are still fine.
- **JWT encoding is strict:** verification refuses tokens with padding, spaces, line breaks or stray
  bits in their base64url (RFC 7515). Such a token used to pass, so one signature had many spellings.
- **JWT keys are examined:** a valid signature now comes with a warning if the secret is shorter than
  the hash, the RSA key is under 2048 bits, or the key has the ROCA flaw (CVE-2017-15361). An RSA key
  with a public exponent of 1 (anyone can sign for it) or an even one is refused.
- **JWKS:** sets with two keys of the same kid and type, or with shared secrets next to public keys, are
  refused. So is a key whose `key_ops` does not include `verify`.

### Fixed
- With JavaScript turned off the page was blank: the message that FrostKey needs it was hidden too.
- A token whose header or payload is `null`, or a JWKS with an entry that is not a key, gave an
  internal error instead of a message.

## [1.8.1] — 2026-12-21

Fixes from an internal security review of 1.8.0. No critical or high findings; nothing here was
exploitable to read a password or plaintext.

### Security
- **CI supply chain:** every GitHub Action is pinned to a full commit SHA (Dependabot keeps them
  current), dependencies install with `--ignore-scripts` in every job, and checkouts no longer
  keep the token. The lockfile bot opens a pull request instead of pushing to `main`.
- **Heavy key derivation asks first:** a file or payload whose KDF settings are far above
  FrostKey's own (scrypt over 256 MiB, Argon2id over 64 MiB or four passes, PBKDF2 over 2M
  iterations) needs a confirmation before decryption starts, so a crafted file cannot silently
  freeze or crash a phone tab.
- **JWT:** tokens with a `crit` header are refused (RFC 7515 §4.1.11). The certificate parser
  rejects length bytes that run past the end of the data instead of misreading them.
- **Trusted Types:** the CSP now requires them. The only policy accepts translation strings from
  the source and same-origin script URLs; any other HTML or script sink throws.
- **Clipboard:** copied passwords and passphrases are cleared from the clipboard after 45 seconds.
- **Partial downloads:** if a streamed decryption fails part-way, the app says that an incomplete
  file may be in the Downloads folder.
- The age header MAC is compared in constant time.

## [1.8.0] — 2026-12-21

### Added
- **Personal facts in the strength meter.** An optional field takes your name, birth year, pet or
  city; passwords built from them rate very weak, with a note. Never sent or stored, cleared
  after 5 minutes in the background.
- **For reviewers and contributors:** a threat model (`docs/THREAT_MODEL.md`) mapping every
  guarantee to its code, `CONTRIBUTING.md`, a code of conduct, issue templates (bug, feature,
  crypto review; vulnerabilities go to private reporting) and a pull request checklist.

## [1.7.0] — 2026-12-21

### Changed
- **Smarter strength meter.** The estimate now splits a password into the pieces cracking tools
  guess first: common passwords (English and Turkish), EFF and Turkish dictionary words, names and
  other pronounceable words, years, sequences, repeats and reused separators, and takes the
  cheapest split. `Shizuka-Protect-2026!` drops from "very strong, 128 bits" to "fair, 1.4 years",
  with notes on the words, the year and the pattern. Random passwords and the passphrases the app
  generates still rate strong.

## [1.6.0] — 2026-12-21

### Added
- **age format.** Encrypt files as `.age` or open `.age` files (passphrase recipients), compatible
  with the `age` and `rage` tools. Tested against the age CLI in both directions.
- **Streamed downloads in Firefox and Safari:** large outputs go to disk through the service worker
  instead of memory; a failure discards the partial file.
- **JWT:** certificates, PKCS#1 RSA keys and JWKS (key chosen by `kid`); optional expected `iss` and
  `aud`; a JWK's `use` and `alg` are enforced.
- **EFF Large Wordlist** for English passphrases (7,772 words, 12.9 bits each).
- **Verify what you run:** each deploy publishes `BUILD` and `SHA256SUMS`; `npm run site` and
  `npm run verify-live` rebuild and compare. The version is shown in the footer.
- Password and key fields are emptied after 5 minutes in a background tab.
- Browser tests run in Chromium, Firefox and WebKit, and axe-core checks WCAG 2.2 A/AA.

### Changed
- New runtime dependency: `@noble/ciphers` 2.5.0 (ChaCha20-Poly1305 for age).
- The default number of passphrase words follows the list (about 77 bits).
- Turkish list: 14 words removed that collide when typed without Turkish letters or were
  misspelled (2,113 words).

### Fixed
- Passphrases wrap at separators instead of mid-word.

## [1.5.0] — 2026-12-21

### Added
- **JWT signature verification** for HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512
  and EdDSA, with the key as a PEM public key, a JWK or (HS*) the secret. `alg: none`, algorithm
  confusion and pasted private keys are refused.
- **Large files stream to disk** in desktop Chrome and Edge (over 64 MB). The file is committed only
  after every chunk is verified; a wrong password leaves nothing behind. Other browsers show a
  memory warning above 512 MB.
- **Clickjacking protection:** inside a frame FrostKey refuses to start.
- **Accessibility:** ARIA tabs with arrow keys, Home and End; every field has a name; focus ring;
  reduced-motion support. Browser tests check names and WCAG AA contrast in both languages.

### Changed
- **Security fixes arrive one visit sooner:** the service worker is now network first, falling
  back to the cache only when offline.
- Passphrases default to **7 words** (~77 bits, the same as 6 words from the EFF list).
- Buttons use a darker purple so white text meets WCAG AA (4.95:1, was 3.29:1).
- Tests run on Node.js 24 with stable type stripping; `package-lock.json` is generated by CI.
- TypeScript 7.1.2 and Playwright 1.66.0 (Dependabot #4, #5).

### Fixed
- Switching the built-in word list no longer wipes a search typed while the list was loading.

## [1.4.0] — 2026-12-21

### Changed
- **Argon2id now comes from [`@noble/hashes`](https://github.com/paulmillr/noble-hashes)** (2.5.0,
  pinned), a small, dependency-free and independently audited library, instead of FrostKey's own
  implementation. Output is identical, so existing payloads and files decrypt as before.
- The build copies the needed files into `dist/vendor/` with their licence: no CDN, still offline.
- FrostKey's own Argon2/BLAKE2b moved to `test/reference/` and is used to cross-check noble.
- Dependabot now also watches npm dependencies.

## [1.3.0] — 2026-12-20

### Added
- **Argon2id key derivation** (OWASP settings: 19 MiB, 2 passes, 1 lane) for text and files,
  implemented in dependency-free TypeScript and verified against the RFC 9106 test vectors. It runs
  in a Web Worker so the page stays responsive.
- **Chunked file encryption (FKF2).** Files are read and encrypted in 1 MiB chunks using the STREAM
  construction; reordering, mixing chunks between files and truncation are detected. The size limit
  rises from 256 MB to 4 GB and a progress indicator shows how far along it is.
- **Larger word lists:** 2,586 English and 2,127 Turkish words (about 11 bits per word, up from 10.4).

### Changed
- New text payloads use the `FK2.` format, which records the key-derivation settings and
  authenticates the header. `FK1.` text and `FKF1` files still decrypt.

## [1.2.0] — 2026-12-20

### Added
- **Turkish interface.** Switch between English and Turkish from the header; Turkish is picked
  automatically for Turkish browsers and the choice is remembered. Errors, warnings, units and
  number formats are translated too.
- **Browser tests in CI.** Nine Playwright tests run the built app in Chromium on every push
  (text and file round trips, breach-check privacy, passphrase flows, Turkish UI, phone layout,
  offline mode). Deploys wait for them.
- **Passphrase: pick your own words.** Browse or search the word list and tap words to put them
  in the passphrase. They land in random positions; the entropy shown counts only the random words.
- **Passphrase: word-file first.** The tab now asks whether you have your own word file and shows
  the expected `.txt` format (one word per line) before generating anything.

### Fixed
- The offline cache now includes every module; a test fails if a new module is not precached.
- Generated values (passphrases, passwords, hashes, payloads) are marked `translate="no"`, so
  browser auto-translation no longer rewrites them into different words.

## [1.1.0] — 2026-12-20

### Added
- **File encryption.** Encrypt any file up to 256 MB into a `.fkey` file and decrypt it again,
  with the original name restored. The header is authenticated, so it cannot be swapped.
- **Passphrase generator** with a 1,309-word English list, a 1,403-word Turkish list and support
  for **your own word list** (paste or `.txt`, diceware format works).
- **Breach check** against Have I Been Pwned using k-anonymity. Opt-in: nothing is sent until you
  press the button, and then only the first 5 characters of the password's SHA-1.
- **Installable app (PWA)** that works offline.

### Changed
- The code base is now **TypeScript** (strict mode). The browser still loads plain ES modules and
  there are still no runtime dependencies.
- The CSP allows one host, `api.pwnedpasswords.com`, for the breach check.

## [1.0.0] — 2026-12-20

First release: password strength, generator, hashing, AES-256-GCM text encryption and a JWT inspector.
