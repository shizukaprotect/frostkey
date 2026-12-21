# Security policy

FrostKey is a client-side crypto toolkit, so security reports are welcome and taken seriously.

## Supported versions

Only the latest version on `main` (the one deployed to https://shizukaprotect.github.io/frostkey/) is supported.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report privately through the **Security** tab of this repository: **Report a vulnerability**. Include:

- what you found and which tool it affects (Strength, Generator, Passphrase, Hash, Encrypt, JWT)
- steps or a payload to reproduce it
- the browser and version you used

You should get a first reply within a few days.

## Scope

In scope: flaws in the crypto code (`src/core.ts`, `src/files.ts`, `src/age.ts`, `src/kdf.ts`, `src/passphrase.ts`, `src/boot.ts`, `sw.js`), weak randomness, the `.fkey` (FKF1/FKF2) and `FK1.`/`FK2.` formats, the age parser accepting a malformed or downgraded header, the breach check sending more than the 5-character hash prefix, CSP bypasses, ways to run FrostKey inside a frame (clickjacking), JWT signatures accepted when they should not be, a partial plaintext file left on disk after a failed decryption, the service worker caching something it should not or leaking a streamed download, a live site that does not match `SHA256SUMS`, and anything that could leak data out of the page.

Bugs in `@noble/hashes` or `@noble/ciphers` themselves should be reported to the project concerned; tell us too, so we can update.

Out of scope: the strength meter giving an estimate you disagree with (it is an estimate by design), and issues that need a compromised browser or device.
