# Changelog

## [Unreleased]

### Added
- **Passphrase: pick your own words.** Browse or search the word list and tap words to put them
  in the passphrase. They land in random positions; the entropy shown counts only the random words.
- **Passphrase: word-file first.** The tab now asks whether you have your own word file and shows
  the expected `.txt` format (one word per line) before generating anything.

### Fixed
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
