# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repository is

The desktop agent (Python, `pysatochip`) that lets the **Seedkeeper-Browser** extension (a KeePassXC-Browser fork,
sibling repo `../seedkeeper-browser`, which has its own CLAUDE.md) fill logins, credit cards and identities stored on
a **Seedkeeper** smartcard. `README.md` is the user-facing reference and is detailed: card secret formats, protocol
additions, settings table, site-matching rules, passkeys, packaging. `specification-password-derivation.md` specifies
derived passwords and the Nostr sync (with test vectors). Keep both up to date when behaviour changes; the README's
"Not done yet" section lists known gaps.

```
extension ──native messaging──▶ shim ──local socket / named pipe──▶ agent ──PC/SC──▶ card
```

Security invariants the design depends on: the PIN never reaches the browser (entered only in the agent's own
windows); `get-logins` returns entries without passwords; secrets are exported one at a time at fill time, after
the agent re-checks the site match; nothing secret is written to disk (`config.json` holds settings, browser keys
and approvals only; derived-password parameters are in `derived-<fingerprint>.zenc`, encrypted with a card-derived key).
Native host name `constants.NATIVE_HOST_NAME` must match `keepassClient.nativeHostName` in the extension.

## Commands

```bash
python3 -m venv .venv
.venv/bin/pip install -e /path/to/pysatochip          # or from PyPI (>=0.18.10)
.venv/bin/pip install -e '.[gui,test,sync]'            # gui = PySide6, sync = Nostr (coincurve, websockets)

.venv/bin/python -m pytest                             # whole suite (~10 s)
.venv/bin/python -m pytest tests/test_session.py       # one file
.venv/bin/python -m pytest tests/test_matching.py -k wildcard   # by name

.venv/bin/python -m seedkeeper_agent run --no-gui --mock-card   # no reader needed; mock PIN 123456
.venv/bin/python -m seedkeeper_agent run                        # Qt tray UI, real card via PC/SC
.venv/bin/python -m seedkeeper_agent install --chrome-id <id> --firefox-id seedkeeper-browser@satochip.io
```

- No linter/formatter is configured.
- `tests/test_qt_ui.py` is skipped without PySide6 and runs dialogs in subprocesses with `QT_QPA_PLATFORM=offscreen`;
  `tests/test_nostr_sync.py` is skipped without the `sync` extras.
- `--mock-card [FILE]` stores secrets in plaintext (`<config>/mock-card.json` by default). `--auto-approve-for-tests`
  (requires `--mock-card`) enters the PIN and accepts everything; `--derive-for-tests` makes `generate-password`
  answer with a derived password. These are used by the browser end-to-end test in the sibling repo:
  `SEEDKEEPER_AGENT_DIR=../seedkeeper-agent npx playwright test tests/seedkeeper-agent.spec.ts --project=chromium`
  (run from `../seedkeeper-browser`, Node 20+). `SEEDKEEPER_AGENT_ARGS` passes extra args to an agent the shim starts.
- Packaging: `package/` (PyInstaller spec `seedkeeper_agent.spec`, entry points `entry_agent.py`/`entry_shim.py`,
  per-OS build scripts) and `.github/workflows/build.yml` (builds on `main` pushes and tags; signs on tags/manual runs).
  Locally: `./package/linux/build.sh` (needs `nfpm`, `appimagetool`), `./package/macos/build.sh`, `package\windows\build.ps1`.
- Each build script runs `seedkeeper-agent self-test` on the bundled program: it loads every optional part (Nostr sync
  through coincurve's native library, Qt, pyscard, BIP39 and Public Suffix List data) and fails the build if one is
  missing. Modules imported inside functions or lazily may need `hiddenimports`/`binaries` in the spec; add a check to
  `_self_test_checks()` in `__main__.py` for any new optional dependency.

## Architecture

Core layering (each layer only talks to the one below):

- `shim.py` — native messaging host launched by the browser. Only re-frames bytes between stdin/stdout and the agent
  socket (`framing.py`: native-endian length prefix on the browser side, little-endian on the socket). Stays alive
  across agent restarts and adds its own unencrypted messages (`agent-connected`, `agent-disconnected`, `start-agent`).
  Starts the agent detached if `shim_autostart_agent`.
- `server.py` (`AgentServer`) — asyncio Unix socket (0600, private dir) or Windows named pipe. Every request is run
  in a `ThreadPoolExecutor` via `ProtocolHandler.handle`, because handlers block on card I/O and user dialogs.
  Also polls `Session.poll()` (card insert/removal, idle lock) and broadcasts session events
  (`database-locked`/`unlocked`) to all connections via `Session.listeners`. A second `run` detects the live socket
  (`AlreadyRunning`) and asks the running agent to show its Settings window.
- `protocol.py` (`ProtocolHandler`) — keepassxc-protocol: NaCl box encryption, nonce checks, association keys.
  One `_do_<action>` method per action (dashes → underscores); it validates input then calls into `Session`.
- `session.py` (`Session`, the largest module) — lock state, the in-memory site index (built at unlock from secret
  **headers** only), approvals, export rate limits, and every card operation. `_card_lock` serialises all card
  commands; `_state_lock` guards state; PIN prompts run on their own thread and can be cancelled.
- `card.py` — `CardBackend` interface with two implementations: `MockCard` (used by all tests and `--mock-card`) and
  `PysatochipCard` (real card, secure channel, card-reset detection, FIDO applet switching for passkeys).
- `ui.py` — `UserInterface` interface (ask_pin, confirm, choose, ask_generator, show_* windows, notify, set_state)
  with `TerminalUserInterface` and `ScriptedUserInterface` (tests); `qt_ui.py` is the PySide6 implementation. Session
  calls the UI from worker threads; `QtUserInterface` marshals each call onto the GUI thread through a queued
  `Signal` and blocks on a future. In GUI mode (`__main__.cmd_run`) Qt owns the main thread and the asyncio server
  runs in a separate thread; tray actions that touch the card are dispatched to background threads.

Data formats and features, each in its own module with matching tests:
`secret_format.py` (Password secrets, subtype `0x01`: login/url in the label), `credit_card.py` (type `0xC2`),
`identity.py` (type `0xC3`, byte-compatible with Satochip-Utils), `matching.py` (site matching with the bundled
Public Suffix List; the agent, not the extension, decides matches and `autoFill`), `derivation.py` /
`derived_index.py` / `derived_store.py` (derived passwords from a card master password, encrypted per-master store),
`nostr_sync.py` (NIP-44 sync of that store), `passkeys.py` + `ctaphid.py` + `uhid.py` (Linux-only virtual FIDO HID
device bridging to the card's FIDO2 applet), `install.py` (native-messaging manifests / Windows registry,
autostart, launcher), `paths.py` (per-OS config and socket locations, frozen/AppImage/app-bundle detection),
`config.py` (settings with defaults and validation).

Tests drive the protocol end to end with `FakeExtension` in `tests/conftest.py` (speaks the protocol like the
extension's `client.js`/`keepass.js`), a `FakeClock` for timeouts and rate limits, `MockCard` and
`ScriptedUserInterface`. `test_ipc.py` runs the real shim process against the socket server.

## Conventions

- Commit subjects: imperative, user-facing description of the feature ("Fill identities stored on the card").
- New protocol actions need a matching change in `../seedkeeper-browser` (`background/keepass.js`, `event.js`), and
  a mention in the README's protocol summary.
- New settings: add the default and validation in `config.py`, the field in the Qt Settings window, and a row in
  the README settings table.
