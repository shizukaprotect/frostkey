# FrostKey threat model

This document is for reviewers: what FrostKey protects, against whom, what it assumes, and where
the code that matters lives. If you find a way to break any guarantee below, please report it
privately (see [SECURITY.md](../SECURITY.md)).

## What is protected

| Asset | Guarantee |
|---|---|
| Passwords and keys typed into the page | Never leave the device, except the opt-in breach check (5 hex characters of the SHA-1) |
| Text and files you encrypt | Confidential and tamper-evident without the password; wrong password, edits, reordering, truncation are all detected |
| The app code you run | Matches the open source code of the commit in `BUILD` (checkable with `npm run verify-live`) |

## Adversaries

| Adversary | Can | FrostKey's answer |
|---|---|---|
| Someone holding a ciphertext or `.fkey`/`.age` file | Unlimited offline guessing | Argon2id (19 MiB, 2 passes) or scrypt (2¹⁸) makes each guess expensive; the strength meter warns about guessable passwords |
| Someone who can modify a ciphertext | Flip bits, swap, drop or reorder chunks, change the header | AES-GCM / ChaCha20-Poly1305 per chunk, header as additional data, chunk index and last-chunk flag in the nonce (STREAM) |
| A crafted input file | Ask for absurd KDF parameters, huge sizes, malformed headers | Parameters are bounded on decryption (`src/kdf.ts` `LIMITS`, age work factor ≤ 2²⁰), and settings far above FrostKey's own need a confirmation first (`checkCost`); headers parsed strictly |
| A malicious web page | Frame FrostKey to trick clicks (clickjacking) | The app refuses to start inside a frame (`src/boot.ts`) |
| A network attacker | Read or change traffic | HTTPS (GitHub Pages); the CSP allows no other origin except the breach-check API |
| The breach-check API | Learn which password you checked | k-anonymity: it sees 5 of 40 hex characters and answers with hundreds of candidates, padded |
| A forged or confused JWT | `alg: none`, HS256 signed with a public key, unknown `crit` extensions | All refused (`verifyJwt` in `src/core.ts`) |
| A weak or broken public key | Anyone can forge for it: exponent 1, a point of tiny order, a modulus that is easy to factor | Refused or flagged (`src/keys.ts`); an unknown weakness is not found |
| Injected markup or script | Reach an HTML or script sink with attacker text | The CSP requires Trusted Types; the one policy (`src/trusted.ts`) accepts only translation strings and same-origin script URLs |
| A compromised build dependency or Action | Run code in CI and change the published site | Actions pinned to commit SHAs, installs with `--ignore-scripts`, lockfile changes go through a pull request |

## Assumptions and limits (out of scope)

- **The browser and the device are trusted.** Malware, a malicious browser extension or a
  compromised OS can read anything on the page.
- **The server is trusted at load time.** GitHub (or whoever controls the account) could serve
  different code, even to one user only. `SHA256SUMS` lets anyone detect this after the fact; it
  cannot prevent it. For the strongest guarantee, build and run your own copy (`npm run site`).
- **JavaScript cannot wipe memory.** Secrets stay in memory until the garbage collector frees
  them; FrostKey only drops its references (and clears fields after 5 minutes in the background).
- **The strength meter is an estimate.** It models common cracking strategies, not every attacker.
- **No independent audit yet.**

## Where to look

| Area | File | What to check |
|---|---|---|
| Text format `FK2.` | `src/core.ts` (`encryptText`, `decryptText`) | Header as AAD, IV uniqueness, KDF parameter handling |
| File format FKF2 | `src/files.ts` | Nonce construction, last-chunk flag, size and chunk-count checks, metadata chunk |
| age v1 | `src/age.ts` | Header parsing (base64 strictness, stanza rules, MAC), payload chunking, empty last chunk |
| age keys | `src/age-keys.ts` | Bech32 strictness, refusal of points of tiny order, wrapping of the file key; X25519 itself is Web Crypto's |
| Quantum-safe age keys | `src/mlkem.ts`, `src/age-keys.ts` (`combine`, `hpke`) | FrostKey's own, unaudited ML-KEM-768: correctness, implicit rejection, no branches on secrets. Whatever is wrong there, X25519 still protects the file, because both secrets go into the key |
| Split secrets | `src/shares.ts` | FrostKey's own GF(2⁸) and Shamir code: randomness of every coefficient, no tables or branches on secrets, refusal of altered or mixed parts. A holder of too few parts sees the length of the secret |
| Key derivation | `src/kdf.ts`, `src/kdf-worker.ts` | Bounds, encoding, worker message handling |
| Randomness | `src/core.ts` (`generatePassword`), `src/passphrase.ts` | Rejection sampling, no modulo bias |
| JWT | `src/core.ts` (`verifyJwt`) | Algorithm confusion, strict base64url, which key is picked |
| Public keys | `src/keys.ts` | Key parsing (PEM, PKCS#1, certificates, JWK, JWKS) and the checks for weak keys; shared by the JWT and key check tabs |
| Self-test | `src/selftest.ts` | Known answers and their sources, what counts as a refusal. It finds a broken browser or build, not a dishonest copy of the page |
| Service worker | `sw.js` | What is cached, streamed downloads, cross-origin requests left alone |
| Page boot | `src/boot.ts`, `index.html` (CSP), `src/trusted.ts` | Frame check, CSP directives, Trusted Types policy |

Test vectors and fixtures: RFC 9106 (Argon2), files made by the age CLI and openssl in
`test/fixtures/`, cross-checks against an independent Argon2 in `test/reference/`, and systematic damage to every
format in `test/negative.test.ts`. CI also runs the JWT, X25519, AES-GCM, ChaCha20-Poly1305, HKDF, HMAC and ML-KEM code
against [Wycheproof](https://github.com/C2SP/wycheproof) in Node, Chromium, Firefox and WebKit.
