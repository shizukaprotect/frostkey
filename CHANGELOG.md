# Changelog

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
