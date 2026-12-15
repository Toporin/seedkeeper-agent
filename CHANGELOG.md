# Changelog

## 0.1.0 (unreleased)

First version of the Seedkeeper Agent, for the Seedkeeper-Browser extension.

Agent and connection to the browser:
- Agent that owns the Seedkeeper card, and native messaging shim relaying the extension's encrypted messages to it;
  the PIN is entered only in the agent's window
- Protocol based on keepassxc-protocol: logins are listed without passwords, and `get-credential` exports one
  password when it is filled, after the agent checks the site again
- The shim stays connected to the browser when the agent stops or restarts, and reconnects when it is back
- Fix the connection on Windows ("Message encryption failed"): the shim's requests waited behind its pending read of
  the agent's named pipe, now opened for overlapped I/O; the build's self-test checks this
- Recover from card resets by other programs; only successful exports count towards the export limits

Passwords:
- Store logins as Password secrets with login and site in the label (subtype `0x01`), so they are listed without
  exporting any password
- `check-password` tells the extension whether a submitted password is already saved, without exporting it;
  updating an entry with another login saves a new entry instead of renaming it
- Passwords derived from a master password on the card (spec: `specification-password-derivation.md`), with an
  encrypted file of derived accounts per master password
- Sync of the derived accounts through Nostr relays: automatic or from the tray menu, with deletion records and
  conflict handling; shows the Nostr address of each synced database
- Password generator: choose a random or derived password; a random password can be shown, regenerated or edited,
  and its strength is rated from how it was generated

Credit cards and identities:
- Fill credit cards stored on the card (type `0xC2`), and save a new card submitted in a page
  (spec: `specification-credit-card-object-format.md`)
- Fill identities stored on the card (type `0xC3`): names, email, address, phone, birthday...
  (spec: `specification-identity-object-format.md`)

Passkeys:
- Linux: passkeys of a Seedkeeper Pro card in browsers, through a virtual USB FIDO device, with a confirmation in the
  agent for each use

Tray menu:
- List stored credit card objects (cardholder name and masked number) and identity objects (name and email), read
  from the secret headers
- List stored password accounts, with the number of secrets on the card and its free and total memory
- List derived password accounts
- About window, with the card's Seedkeeper applet version, and which copy of the agent runs (.deb/.rpm package,
  AppImage, macOS app, Windows installation or source checkout, and its location); also logged at start
- Settings window: all settings, start at login, removal of browser associations and remembered approvals

Packaging:
- Windows installer, macOS DMG (Intel and Apple Silicon), Linux .deb, .rpm and AppImage, built by GitHub Actions;
  Windows and macOS builds are signed on tags
- The packaged agent registers itself with the installed browsers at every start
- Linux packages need glibc 2.35 or newer (Ubuntu 22.04, Debian 12, Fedora 36): the .deb and .rpm depend on it, and
  the AppImage says so instead of failing to start
- Uninstall: the .deb and .rpm stop the running agents when the package is removed (not on upgrade); README section
  on uninstalling each package and what it leaves behind
- Built-in extension IDs: Chrome Web Store, Edge Add-ons, Firefox, and the development ID of the unpacked
  Seedkeeper-Browser extension (fixed by the key in its Chromium manifests), so it needs no `install --chrome-id`
- Fix "Sync login databases" in the packaged agents: coincurve's own cffi module was missing from the bundle. A new
  `seedkeeper-agent self-test` command, run by every build script, checks that Nostr sync, Qt, PC/SC, BIP39 and the
  Public Suffix List load in the bundled program; when sync is unavailable, the error now gives the cause
- Fix sync in the macOS app, where no relay could be reached ("certificate verify failed"): relays are verified with
  certifi's CA certificates in addition to the system's. Sync now stops with the cause when no relay can be read,
  instead of publishing as if the relays had no copy
- GPL-3.0 license
