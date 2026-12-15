# Seedkeeper Agent

Desktop agent that lets the **Seedkeeper-Browser** extension (a fork of KeePassXC-Browser) fill website
logins stored on a **Seedkeeper** smartcard (applet v0.2, `PASSWORD` secrets).

```
browser extension ──native messaging──▶ shim ──local socket──▶ agent ──PC/SC + secure channel──▶ card
```

- The **agent** (`seedkeeper-agent run`) runs once per user session, owns the card, keeps the site index in
  memory, and shows the PIN window and confirmations in its own native windows. The PIN never enters the browser.
- The **shim** (`python -m seedkeeper_agent.shim`) is the native messaging host the browser launches. It only
  relays encrypted frames between the browser and the agent's socket.
- The protocol is a subset of [keepassxc-protocol](https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-protocol.md):
  `get-logins` returns entries **without passwords**, and a new `get-credential` action returns one password after
  the agent re-checks the site. A new `check-password` action tells the extension whether a submitted password is
  the one saved for that login on the page (compared with the card's secret fingerprints, or a derivation: nothing is
  exported), so it does not offer to save it again. `set-login` with the `uuid` of an entry with another login saves a
  new entry rather than renaming that one. `get-credit-cards` lists the credit cards on the card from their labels,
  `get-credit-card` returns one of them for a fill, and `set-credit-card` saves a card submitted in a page (see
  Credit cards). `get-identities` and `get-identity` do the same for identities (see Identities). Passkeys, groups, TOTP and Auto-Type are
  not supported.

## Install (packages)

Download the package for your system from the releases page, and install it once. Then install the
**Seedkeeper-Browser** extension, click its icon, **Connect**, and accept in the agent's window.

| System | Package | What it installs |
| --- | --- | --- |
| Windows | `Seedkeeper-Agent-<version>-windows-x64-setup.exe` (signed) | per user, no administrator rights: `%LOCALAPPDATA%\Programs\Seedkeeper Agent`, browser registry keys, start at login, Start menu entry |
| macOS | `Seedkeeper-Agent-<version>-macos-<arm64\|x86_64>.dmg` (signed, notarized) | drag the app to Applications and open it once: it registers itself with the browsers and turns on the start at login |
| Debian, Ubuntu | `seedkeeper-agent_<version>_amd64.deb` | `/opt/seedkeeper-agent`, manifests for all users and browsers, start at login, menu entry, passkeys udev rule; depends on `pcscd` |
| Fedora, openSUSE | `seedkeeper-agent-<version>.x86_64.rpm` | same as the .deb; depends on `pcsc-lite` and enables `pcscd.socket` |
| Other Linux | `Seedkeeper-Agent-<version>-x86_64.AppImage` | nothing system-wide: make it executable and run it once, it registers itself for your user. Install `pcscd` yourself; keep the file where it is (run it again after moving it) |

The Linux packages need glibc 2.35 or newer: Ubuntu 22.04, Debian 12, Fedora 36 or later (x86_64). On an older
system, apt and dnf refuse to install the .deb and .rpm (they depend on `libc6 (>= 2.35)` or `glibc >= 2.35`), and the
AppImage shows a message instead of starting. The version is the newest one the bundled binaries need (the build
system's Python, Qt): `package/linux/build.sh` reads it from them and writes it in the packages.

The agent then starts at login, and also when a browser needs it and it is not running. Both can be turned off in the
tray menu **Settings...** ("Start the agent at login", "Start the agent when a browser needs it"). After **Quit**,
the agent stays stopped until the next login, a browser restart, a start from the menu or Launchpad, or the
extension's **Start Seedkeeper Agent** button. Starting it again while it runs opens its Settings window (also the way
in on desktops without a system tray).

A packaged agent registers itself with the browsers at every start (`register`): it follows a moved AppImage or app,
and covers browsers installed since. The Linux packages install system-wide manifests instead
(`/etc/opt/chrome`, `/etc/chromium`, `/etc/opt/edge`, `/usr/lib/mozilla`, `/usr/lib64/mozilla`
`.../native-messaging-hosts/`) and `/etc/xdg/autostart/seedkeeper-agent.desktop`; turning the start at login off
writes a `Hidden=true` entry in `~/.config/autostart`.

To uninstall, see [Uninstall](#uninstall).

The extension IDs allowed to start the agent are built in (`constants.EXTENSION_IDS`: the Chrome Web Store and Edge
Add-ons IDs, the Firefox ID, and the development ID `pgfmlbadpmamehfoapmdpjjlalimbmfb` that the `key` in
seedkeeper-browser's Chromium manifests gives the unpacked extension). Others, e.g. an unpacked extension without that
key, are added with `install --chrome-id <id>` and kept in `config.json`.

Building the packages: `package/` (PyInstaller spec, `windows/` Inno Setup, `macos/` app and DMG, `linux/` nfpm and
AppImage) and `.github/workflows/build.yml`, which signs the Windows and macOS builds on tags. Locally:
`./package/linux/build.sh` (needs `nfpm` and `appimagetool`), `./package/macos/build.sh`,
`package\windows\build.ps1` then `iscc /DVersion=<version> package\windows\seedkeeper-agent.iss`.

## Install for development (Linux, macOS)

Requirements: Python 3.10+, `pcscd` running (Linux), a PC/SC reader.

```bash
python3 -m venv .venv
.venv/bin/pip install -e /path/to/pysatochip   # or from PyPI
.venv/bin/pip install -e '.[gui,test]'    # add ',sync' for Nostr sync of derived passwords
```

Load the extension unpacked from `seedkeeper-browser/keepassxc-browser` (Chromium: `chrome://extensions`, developer
mode; Firefox: run `npm run debug:firefox` in seedkeeper-browser first, then `about:debugging`). Then register the
native messaging host from this checkout:

```bash
.venv/bin/python -m seedkeeper_agent install [--autostart]
```

The unpacked extension already has an allowed ID: its fixed development ID in Chrome and Edge (from the `key` in its
manifest), and `seedkeeper-browser@satochip.io` in Firefox. Add `--chrome-id <id from chrome://extensions>` only for
an extension with another ID.

`install` (or `register`) writes a launcher in the config directory and one manifest per browser profile it finds
(Chrome, Chromium, Brave, Edge, Vivaldi, Firefox; `--all-browsers` writes them all), allowing the built-in extension
IDs plus the given ones (kept in `config.json`). On Windows it writes registry keys under
`HKCU\Software\...\NativeMessagingHosts` instead (Chrome, Chromium, Edge, Brave, Firefox; Vivaldi and Opera read
Chrome's). `uninstall` removes them, the launcher and the start at login.

## Uninstall

The secrets on the card are never affected. Remove the browser extension separately, from the browser.

| Package | How | Left behind (delete it if you want) |
| --- | --- | --- |
| Windows | Settings > Apps > Seedkeeper Agent > Uninstall. It stops the agent, removes the browser registry keys, the start at login and the program, then asks whether to delete your settings (default: keep them) | `%APPDATA%\seedkeeper-agent` if kept (always kept by a silent uninstall) |
| macOS | Tray **Settings... > Remove from this computer...** (browser manifests, LaunchAgent, quits the agent), then move the app to the Trash | `~/Library/Application Support/seedkeeper-agent` |
| Debian, Ubuntu | `sudo apt remove seedkeeper-agent`. Stops the running agents, removes the program, the system-wide browser manifests, the start at login, the menu entry and the passkeys udev rule (`pcscd` stays installed) | `~/.config/seedkeeper-agent`; `~/.config/autostart/seedkeeper-agent.desktop` if you turned the start at login off; per-user browser manifests if you added IDs with `install --chrome-id` (run `seedkeeper-agent uninstall` before removing the package to remove those) |
| Fedora, openSUSE | `sudo dnf remove seedkeeper-agent` (`sudo zypper remove seedkeeper-agent`): same as Debian | same as Debian |
| AppImage | Tray **Settings... > Remove from this computer...** (per-user browser manifests, start at login, quits the agent), then delete the `.AppImage` file | `~/.config/seedkeeper-agent` |
| Source checkout | `.venv/bin/python -m seedkeeper_agent uninstall` (browser manifests, launcher, start at login), then delete the checkout | `~/.config/seedkeeper-agent` |

On macOS and with the AppImage, use **Remove from this computer...** before deleting the application: otherwise the
start at login and the browser manifests stay, pointing to a program that no longer exists.

Before deleting the settings folder (see Files):

- The `derived-<fingerprint>.zenc` files are the only list of your derived password accounts (domain, login, counter,
  type, length), unless you synced them through Nostr (**Sync login databases...**). The card derives the passwords
  again only from those parameters: sync first, or keep the folder.
- `config.json` holds the browser associations: after reinstalling without it, each browser must click **Connect**
  and be accepted again.

## Run

```bash
.venv/bin/python -m seedkeeper_agent run                 # tray icon, PIN and confirmation windows (PySide6)
.venv/bin/python -m seedkeeper_agent run --no-gui        # PIN and confirmations in the terminal
.venv/bin/python -m seedkeeper_agent run --no-gui --mock-card   # simulated card, PIN 123456
```

If the agent is not running when the browser launches the shim, the shim starts it (setting
`shim_autostart_agent`). The shim then stays open for as long as the browser keeps the extension's port: when the
agent stops or restarts, it shows the card as locked in the extension, answers requests with "Seedkeeper Agent is
not running", and reconnects when the agent is back (it never restarts the agent itself at that point, so the agent
can be kept stopped). It then sends `agent-connected`, and the extension exchanges keys again: no Reload needed.

The shim also has messages of its own, not part of the agent protocol: it sends `agent-disconnected` when the agent
is not reachable (at launch, or after `database-locked`), and answers `start-agent` from the extension (its **Start
Seedkeeper Agent** button) by starting the agent even with `shim_autostart_agent` off, then
`{"action": "start-agent", "success": "true"}` (or an `errorCode`). A browser may start the agent program itself as
the host (the AppImage is a single program): it then acts as the shim. The shim starts the agent detached: on
Windows out of the browser's job object, on macOS through LaunchServices (`open -a`). `SEEDKEEPER_AGENT_ARGS` adds
arguments to the agent it starts (tests: `--no-gui --mock-card ...`).
`--mock-card [FILE]` stores secrets **in plaintext** (default `<config>/mock-card.json`): development only.

Then in the browser: click the extension icon, **Connect**, accept in the agent window. Inserting the card opens the
PIN window; the extension receives `database-unlocked`.

## Card format

The agent uses Password secrets (type `0x90`) with subtype `0x01` (`SEEDKEEPER_PASSWORD_SUBTYPE_LABEL_WITH_META`):

- secret data: `[password_size(1b) | password]`;
- header label: `[descriptor_size(1b) | descriptor | login_size(1b) | login | url_size(1b) | url]`, UTF-8, each
  field optional but not all empty, 127 bytes at most.

Login and site are therefore read from the secret headers at unlock, without exporting any password. When saving
from the browser, the descriptor is empty and `url` is the compact domain of the page: host in Punycode without
`www.`, plus `:port` if not the default (`accounts.google.com`, `intranet:8080`); login and domain must fit in 124
bytes. `url` may also list several domains separated by spaces, or a wildcard such as `*.example.co.uk`.
Updating a password imports a new secret (keeping the descriptor) and deletes the old one.

Password secrets with the default subtype `0x00` (login and URL inside the secret), and the `sk:<host>|<login>`
label convention of early test builds, are deprecated and ignored.

### Credit cards

Credit card secrets have type `0xC2`, subtype `0x00` (`credit_card.py`; full format, fill rules and worked examples:
[specification-credit-card-object-format.md](specification-credit-card-object-format.md)). Label and secret data are size-prefixed fields
(`[size(1b) | bytes]`, each field may be empty, trailing empty fields may be left out):

- header label (127 bytes at most): `descriptor | cc_name | cc_first_digits | cc_last_digits`;
- secret data: `cc_number | cc_exp (MMYY) | cc_csc | cc_given_name | cc_additional_name | cc_family_name`.

Text fields are UTF-8. Digit fields are packed BCD with an `F` filler nibble (`"123"` → `12 3F`). The cards are listed
at unlock from their labels (e.g. "John Doe - 4111 **** **** 1111"); the secret is exported only when the user chooses
a card in a page's card field. That fill is approved like a password fill (`approval_mode`, per card and site; a frame
of another site, e.g. a payment provider's, is named and approved with its page), with a warning on every fill into a
page that is not HTTPS. Exports count towards the burst limit. pysatochip needs no change for this type.

When a form with a new card number is submitted, the extension offers to save it; `set-credit-card` then asks the
user to confirm in the agent window and imports the card (label: cardholder name, shortened to fit, and the first and
last 4 digits; empty descriptor).

The tray menu's **List stored credit card objects** lists the credit cards on the unlocked card: cardholder name,
masked number and descriptor, read from the secret headers (nothing is exported).

### Identities

Identity secrets have type `0xC3`, subtype `0x00`, as specified in the "SeedKeeper Identity Object Format"
([specification-identity-object-format.md](specification-identity-object-format.md);
`identity.py`, byte-compatible with the reference implementation and with Satochip-Utils). The label holds the
profile label, email, given and family names, and a flags byte (sex, honorific, name order); the secret holds phone,
address, birthday, language, organization and the rest. The agent derives the 27 autocomplete attributes by the
specification's rules. `get-identities` lists the identities from their labels with the attributes the header gives
(`name` without the middle name, given and family names, honorific, email, sex), so the extension fills
name-and-email forms without exporting anything; `get-identity` exports one identity for other fields, approved
like a credit card fill.

The tray menu's **List stored identity objects** lists the identities on the unlocked card: name (without the
middle name), email and profile label, read from the secret headers (nothing is exported).

## Derived passwords

A password can also be **derived** from a master password on the card (type `0x91`) instead of being stored on it:
the card computes HMAC-SHA512 of the master password with a salt made of the site, the login and a counter, and the
agent turns the result into a password string (LessPass rendering) or a BIP39 mnemonic. No card memory is used per
site; the parameters (domain, login, counter, type, length) are kept in an encrypted file per master password
(`derived-<fingerprint>.zenc`, AES-256-GCM with a key also derived by the card), and can be shared between computers
through Nostr relays (tray menu **Sync login databases...**, needs `pip install -e '.[sync]'`). On the relays the file is
encrypted a second time with NIP-44 under a dedicated key: they see a public key, a padded size and update times,
but not the content or the master password fingerprint.

When the extension's password generator is used on a site, the agent asks for a random or a derived password (for a
random one: type, character sets and length, a password you can show, regenerate or edit, and its strength); when
that derived password is then saved, it asks whether to keep it as a derived password or store it on the card. The
master password `Seedkeeper-agent-master-password` is created on the card the first time. Derived entries are listed
and filled like the others. The tray menu's **List stored password accounts** shows the logins stored on the card
(domain, login and secret fingerprint, read from the secret headers: no password is exported), with the number of
secrets of all types on the card and its free and total memory in bytes, and **List derived
password accounts** shows, for each master password on the
unlocked card, the saved domains and logins with their length, counter and character sets (never the passwords).
**Sync login databases...** explains what is sent, then, if you click Sync, fetches the copy on the Nostr relays,
merges it with the local file and publishes the result; the card must be inserted and unlocked. A login changed on
two computers with the same counter before they synced is a conflict: one version is kept, the same on every
computer, and the window lists it. To review what is published, the window gives the Nostr address (`naddr`) of
each database, with a link to a web viewer; the log also has the id (and `nevent`) of each event. Full details and test vectors: [specification-password-derivation.md](specification-password-derivation.md).

## Passkeys (Seedkeeper Pro, Linux)

A Seedkeeper Pro card also has a FIDO2 applet ([FIDO2Applet](https://github.com/BryanJacobs/FIDO2Applet)).
Windows and macOS use its passkeys directly. Chrome on Linux only uses USB security keys, so while the agent runs and
a card with the FIDO2 applet is inserted, the agent shows the card to browsers as a virtual USB FIDO device
(`passkeys.py`, ported from [fido2-hid-bridge](https://github.com/BryanJacobs/fido2-hid-bridge)). One-time setup, as
root, to let the logged-in user create it through `/dev/uhid`:

```bash
.venv/bin/python -m seedkeeper_agent passkeys-setup            # explains, and shows the udev rule
sudo .venv/bin/python -m seedkeeper_agent passkeys-setup --write
```

- The card has no button: each passkey creation and sign-in opens a confirmation in the agent (Allow/Deny), which
  stands for touching the key. The browser asks for the FIDO2 PIN, if one is set, in its own window: it is the
  applet's PIN, not the Seedkeeper PIN.
- The card has no logical channels, and selecting the FIDO2 applet logs the Seedkeeper applet out. While the bridge
  runs, the agent therefore keeps the Seedkeeper PIN in memory (in pysatochip's cache) after unlocking, and logs back
  in after each passkey use, so the extension stays unlocked. The PIN is dropped when the card is removed, when the
  agent locks (tray, idle timeout, browsers closed) and when it stops; it is never written to disk. Without the bridge
  (other platforms, `passkeys` false, or no access to `/dev/uhid`) the PIN is not kept.
- Password fills wait while a passkey request is in progress (at most a few seconds after it, or until its
  confirmation is answered).
- The applet's getInfo is read once per insertion, so the browser's probes do not switch applets.

## Files

| Platform | Config (`config.json`, `agent.log`) | Socket |
| --- | --- | --- |
| Linux | `$XDG_CONFIG_HOME/seedkeeper-agent` | `$XDG_RUNTIME_DIR/seedkeeper-agent/agent.sock` |
| macOS | `~/Library/Application Support/seedkeeper-agent` | same directory, `agent.sock` |
| Windows | `%APPDATA%\seedkeeper-agent` | named pipe `\\.\pipe\seedkeeper-agent-<user>` |

`config.json` holds settings, the browsers' public identification keys (per card) and remembered fill approvals
(secret fingerprint or derived entry id + host). No password or PIN is written to disk. The sites and logins of
derived passwords are in `derived-<fingerprint>.zenc`, encrypted with a key that only the card can derive.

Settings: tray menu **Settings...** (hover a setting for its description; **Save changes** applies them at once, except `passkeys`, which needs a restart), or edit `config.json` and restart the agent. The window can also remove all browser associations or remembered approvals, and **Reset Config** restores the initial state; nothing is written before Save changes.

| Setting | Default | |
| --- | --- | --- |
| `idle_timeout_minutes` | 15 | lock after this long without a request; 0 disables |
| `approval_mode` | `first` | `always`: confirm every fill; `first`: first fill per site and entry; `never` |
| `prompt_pin_on_card_insert` | true | open the PIN window when a card is inserted |
| `lock_when_browsers_closed` | true | lock when no browser is connected for `browsers_closed_grace_seconds` (10) |
| `export_min_interval_seconds` | 1.0 | minimum delay between two password exports |
| `export_burst_limit` / `export_burst_window_seconds` | 30 / 300 | refuse and alert above this many successful exports |
| `password_generator_length` | 16 | length of random passwords: proposed in the generator, or made without asking |
| `shim_autostart_agent` | true | shim starts the agent when it is not running |
| (start at login) | on in packages | not in `config.json`: the OS entry itself (Run key, LaunchAgent, XDG autostart) |
| `nostr_sync` | false | also sync the derived passwords file automatically, at unlock and after each change (needs `.[sync]`) |
| `nostr_relays` | 5 public relays | relays used to sync the derived passwords file |
| `passkeys` | true | Linux: passkeys of a Seedkeeper Pro through a virtual FIDO device (see above) |

## Site matching

Done in the agent, on the tab URL reported by the browser (`matching.py`), against the label's `url`: exact host
first, subdomains of the entry's host (never the reverse), `www.` ignored, port must match, wildcards never over a
public suffix (bundled Public Suffix List, no network lookups). An `http:` page or a form posting to a third site is
**manual only**: never auto-filled, and a manual fill shows a warning naming both domains. After export, the agent
checks the data's fingerprint, and that the header returned with it (signed by the card) still has the indexed
login and url and still matches the page.

## Tests

```bash
.venv/bin/python -m pytest
```

Covers the secret and label format, matching rules, session (lock states, idle/browser-closed lock, approvals,
rate limit, update = import + delete, tampered or relabelled entries, deprecated formats ignored), the protocol end to end with a simulated
extension, the socket server with the real shim process, and the passkey bridge (CTAPHID framing, uhid events over
a socket pair, a simulated FIDO2 applet, applet switching and PIN replay in `PysatochipCard`).

The browser end-to-end test (real Chromium + extension + shim + agent with `--mock-card --auto-approve-for-tests`)
lives in seedkeeper-browser: `SEEDKEEPER_AGENT_DIR=../seedkeeper-agent npx playwright test
tests/seedkeeper-agent.spec.ts --project=chromium` (Node 20+).

## Not done yet

- Not tested against a physical Seedkeeper card; the card path (`PysatochipCard`) is only exercised up to
  PC/SC start-up. The mock card stands in for it in all tests.
- Windows: named pipe uses the default ACL (should be restricted to the current user). The shim's pipe I/O
  (overlapped, so a request is not held up by the pending read) is checked by the build's self-test only.
- Lock on screen lock; checking the calling process on Windows/macOS; "card busy" hand-over to Satochip-Utils.
  When another program resets the card, the agent reconnects without resetting it again, locks and asks for the
  PIN; it does not release the reader when idle.
- Credit cards and identities are created and edited with Satochip-Utils. The agent only saves new credit cards
  submitted in a page; it does not update a renewed card (same first and last digits), nor save identities.
- Store links: the welcome window links to the extension's GitHub releases (`constants.EXTENSION_DOWNLOAD_URL`) until
  it is published in the Chrome Web Store, Edge Add-ons and Firefox Add-ons.
- jCardSim-based tests against the real applet.
