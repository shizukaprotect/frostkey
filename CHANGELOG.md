# Changelog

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
