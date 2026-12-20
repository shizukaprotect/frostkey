# Security policy

FrostKey is a client-side crypto toolkit, so security reports are welcome and taken seriously.

## Supported versions

Only the latest version on `main` (the one deployed to https://shizukaprotect.github.io/frostkey/) is supported.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report privately through the **Security** tab of this repository: **Report a vulnerability**. Include:

- what you found and which tool it affects (Strength, Generator, Hash, Encrypt, JWT)
- steps or a payload to reproduce it
- the browser and version you used

You should get a first reply within a few days.

## Scope

In scope: flaws in the crypto code (`src/core.js`), weak randomness, CSP bypasses, anything that could leak data out of the page.

Out of scope: the strength meter giving an estimate you disagree with (it is an estimate by design), and issues that need a compromised browser or device.
