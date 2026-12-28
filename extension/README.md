# FrostKey Paste Guard

A browser extension that asks before a password, token or private key that you paste reaches a website or AI chat. It offers
to paste the text with the findings blacked out, to paste it as it is, or not at all.

It finds them with the rules and the classifier of [HushHound](https://github.com/shizukaprotect/hushhound), the same as
*Find leaked keys* in FrostKey. Everything happens in the browser: the extension sends nothing, and stores only the names of
websites where you turned it off.

## Install

Not in the extension stores yet. On a computer:

1. Download [frostkey-paste-guard.zip](https://shizukaprotect.github.io/frostkey/extension/frostkey-paste-guard.zip) and unpack it.
2. Chrome, Edge, Brave: open `chrome://extensions`, turn on *Developer mode*, press *Load unpacked* and choose the folder.
3. Firefox: `about:debugging` → *This Firefox* → *Load Temporary Add-on* → `manifest.json`. It is gone after a restart, because
   Firefox keeps only signed add-ons.

Chrome on Android has no extensions.

## Limits

- A password on its own ("Kar-2026!") looks like any other word. It is noticed next to a name (`password=...`), or if it has the
  form of a known key.
- Password fields are left alone: that is where passwords belong.
- It looks at pasted text only, not at typed text or files, and at the first 300,000 characters.
- It cannot run on the pages of the browser itself or of its extension store.

## Build

`npm ci && npm run extension` writes `_extension/unpacked` and the ZIP. The same source always gives the same ZIP.
