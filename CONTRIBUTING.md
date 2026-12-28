# Contributing to FrostKey

Thanks for taking a look. Reviews of the crypto code are the most valuable contribution of all,
so please do not hold back criticism.

## Ways to help

- **Review the crypto.** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) lists what FrostKey
  promises and which file implements each part. Open a *Crypto review* issue with what you find
  (or report privately if it is a vulnerability, see [SECURITY.md](SECURITY.md)).
- **Report a bug** with the *Bug report* template: browser, steps, what you expected.
- **Suggest a feature** with the *Feature request* template.
- **Translate.** All strings are in `src/i18n.ts`; the tests check that every key is translated.

## Development

```sh
npm ci                 # Node.js >= 24.12
npm start              # build and serve on http://localhost:8000
npm test               # unit tests
npm run typecheck
npm run test:e2e       # browser tests (BROWSER=firefox or webkit for other engines)
```

CI also runs FrostKey against [Wycheproof](https://github.com/C2SP/wycheproof), a collection of forged
tokens, keys and ciphertexts. The files are not copied into this repository. To run it yourself:

```sh
git clone --depth 1 https://github.com/C2SP/wycheproof
WYCHEPROOF=$PWD/wycheproof/testvectors_v1 npm test
```

The cases where FrostKey differs on purpose are listed, with the reason, in `test/helpers/wycheproof.ts`.

## Ground rules for changes

- **No new runtime dependencies** without discussion. The two we have (`@noble/hashes`,
  `@noble/ciphers`) are audited and vendored at build time; nothing loads from a CDN.
- **No network requests.** The CSP allows one outside host (the breach check). Keep it that way.
- **Formats are forever.** Changes to `FK2.`, FKF2 or age handling must keep old files
  decryptable and come with tests, including tampering and truncation cases.
- **Tests with every change.** A bug fix starts with a test that fails without it.
- **Both languages.** New user-facing text goes into `src/i18n.ts` in English and Turkish.
- **Accessible.** Every field needs a label; the browser tests check WCAG AA with axe-core.

## Pull requests

Keep them focused, describe the why, and make sure `npm test`, `npm run typecheck` and
`npm run test:e2e` pass. CI runs them in Chromium, Firefox and WebKit.

By contributing you agree that your work is released under the [MIT License](LICENSE) and that
you follow the [Code of Conduct](CODE_OF_CONDUCT.md).
