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
  the agent re-checks the site. Passkeys, groups, TOTP and Auto-Type are not supported.

The design and the threat model are in *Seedkeeper Password Manager Extension — Feasibility & Architecture* (in the
seedkeeper-browser repository).

## Install for development (Linux, macOS)

Requirements: Python 3.10+, `pcscd` running (Linux), a PC/SC reader.

```bash
python3 -m venv .venv
.venv/bin/pip install -e /path/to/pysatochip   # or from PyPI
.venv/bin/pip install -e '.[gui,test]'
```

Load the extension unpacked from `seedkeeper-browser/keepassxc-browser` (Chromium: `chrome://extensions`, developer
mode; Firefox: run `npm run debug:firefox` in seedkeeper-browser first, then `about:debugging`). Then register the
native messaging host with the extension ID shown by the browser:

```bash
.venv/bin/python -m seedkeeper_agent install --chrome-id <id from chrome://extensions> \
    --firefox-id seedkeeper-browser@satochip.io [--autostart]
```

`install` writes a launcher in the config directory and one manifest per browser profile it finds (Chrome, Chromium,
Brave, Edge, Vivaldi, Firefox; `--all-browsers` writes them all). On Windows it writes registry keys under
`HKCU\Software\...\NativeMessagingHosts` instead. `uninstall` removes them.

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
`--mock-card [FILE]` stores secrets **in plaintext** (default `<config>/mock-card.json`): development only.

Then in the browser: click the extension icon, **Connect**, accept in the agent window. Inserting the card opens the
PIN window; the extension receives `database-unlocked`.

### First use with an existing card

Entries saved by the agent are labelled `sk:<host>|<login>` and matched by label without exporting anything.
Password entries created by other tools (Satochip-Utils) have free labels: use **Index other password entries...**
in the tray menu to export each one once (with consent) and read its URL. The result stays in memory.

## Files

| Platform | Config (`config.json`, `agent.log`) | Socket |
| --- | --- | --- |
| Linux | `$XDG_CONFIG_HOME/seedkeeper-agent` | `$XDG_RUNTIME_DIR/seedkeeper-agent/agent.sock` |
| macOS | `~/Library/Application Support/seedkeeper-agent` | same directory, `agent.sock` |
| Windows | `%APPDATA%\seedkeeper-agent` | named pipe `\\.\pipe\seedkeeper-agent-<user>` |

`config.json` holds settings, the browsers' public identification keys (per card) and remembered fill approvals
(secret fingerprint + host). No password, PIN or site list is written to disk.

Settings (edit `config.json`, restart the agent):

| Setting | Default | |
| --- | --- | --- |
| `idle_timeout_minutes` | 15 | lock after this long without a request; 0 disables |
| `approval_mode` | `first` | `always`: confirm every fill; `first`: first fill per site and entry; `never` |
| `prompt_pin_on_card_insert` | true | open the PIN window when a card is inserted |
| `lock_when_browsers_closed` | true | lock when no browser is connected for `browsers_closed_grace_seconds` (10) |
| `export_min_interval_seconds` | 1.0 | minimum delay between two password exports |
| `export_burst_limit` / `export_burst_window_seconds` | 30 / 300 | refuse and alert above this many exports |
| `password_generator_length` | 24 | `generate-password` |
| `shim_autostart_agent` | true | shim starts the agent when it is not running |

## Site matching

Done in the agent, on the tab URL reported by the browser (`matching.py`): exact host first, subdomains of the
entry's host (never the reverse), `www.` ignored, port must match, path only ranks, wildcards only in the secret's
additional URLs and never over a public suffix (bundled Public Suffix List, no network lookups). An `http:` page, an
`http:` entry, or a form posting to a third site is **manual only**: never auto-filled, and a manual fill shows a
warning naming both domains. After export, the agent checks the secret's fingerprint against its header and the
secret's URL field against both the label and the page.

## Tests

```bash
.venv/bin/python -m pytest
```

Covers the secret and label format, matching rules, session (lock states, idle/browser-closed lock, approvals,
rate limit, update = import + delete, tampered or mislabelled entries), the protocol end to end with a simulated
extension, and the socket server with the real shim process.

The browser end-to-end test (real Chromium + extension + shim + agent with `--mock-card --auto-approve-for-tests`)
lives in seedkeeper-browser: `SEEDKEEPER_AGENT_DIR=../seedkeeper-agent npx playwright test
tests/seedkeeper-agent.spec.ts --project=chromium` (Node 20+).

## Not done yet

- Not tested against a physical Seedkeeper card; the card path (`PysatochipCard`) is only exercised up to
  PC/SC start-up. The mock card stands in for it in all tests.
- Windows: named pipe uses the default ACL (should be restricted to the current user), shim pipe I/O and
  registry install are untested.
- Lock on screen lock; checking the calling process on Windows/macOS; "card busy" hand-over to Satochip-Utils
  (the agent locks when another program resets the card session, but does not release the reader when idle).
- Packaging (PyInstaller, MSI, notarised PKG, .deb/.rpm/AppImage) and store extension IDs.
- jCardSim-based tests against the real applet.
