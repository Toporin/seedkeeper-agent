"""Command line: run the agent, act as the native messaging shim, or install it.

Without a command, runs the agent (a packaged agent started from a menu, Launchpad or the AppImage). Started by a
browser as its native messaging host (the AppImage is a single program), acts as the shim.
"""

import argparse
import asyncio
import logging
import logging.handlers
import os
import sys
import threading
import time

from . import __version__
from .config import Config
from .paths import (agent_kind, app_bundle, appimage_path, config_dir, ensure_private_dir, is_frozen,
                    socket_address)


def setup_logging(verbose: bool) -> None:
    ensure_private_dir(config_dir())
    handlers = [logging.handlers.RotatingFileHandler(config_dir() / "agent.log", maxBytes=1_000_000, backupCount=2)]
    if sys.stderr is not None:  # None in a windowed (packaged) build
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not verbose:
        logging.getLogger("pysatochip").setLevel(logging.WARNING)


def make_card(args):
    if args.mock_card is not None:
        from .card import MockCard
        path = args.mock_card or (config_dir() / "mock-card.json")
        logging.getLogger(__name__).warning("Using a MOCK card stored in plaintext at %s (development only)", path)
        return MockCard(pin=args.mock_pin, path=path)
    from .card import PysatochipCard
    return PysatochipCard()


def start_passkeys(card, ui, config):
    from .passkeys import start_bridge
    return start_bridge(card, ui, config.settings["passkeys"])


def cmd_run(args) -> int:
    if args.auto_approve_for_tests and args.mock_card is None:
        print("--auto-approve-for-tests requires --mock-card", file=sys.stderr)
        return 2
    if args.derive_for_tests and not args.auto_approve_for_tests:
        print("--derive-for-tests requires --auto-approve-for-tests", file=sys.stderr)
        return 2
    setup_logging(args.verbose)
    kind, location = agent_kind()
    logging.getLogger(__name__).info("Seedkeeper Agent %s, %s: %s", __version__, kind, location)
    from .server import AgentServer, AlreadyRunning
    from .session import Session

    config = Config()
    card = make_card(args)

    if args.no_gui or args.auto_approve_for_tests:
        from .ui import ScriptedUserInterface, TerminalUserInterface
        if args.auto_approve_for_tests:
            # Enters the PIN and accepts every confirmation: automated tests only.
            ui = ScriptedUserInterface(pin=args.mock_pin, accept=True, remember=True)
            if args.derive_for_tests:
                from .ui import GeneratorChoice
                # generate-password gives a derived password with the proposed parameters
                ui.generator = lambda r: GeneratorChoice(True, r.login, r.counter, r.ptype, r.length)
        else:
            ui = TerminalUserInterface()
        session = Session(card, config, ui)
        server = AgentServer(session, socket_address())
        bridge = None

        async def serve():
            nonlocal bridge
            await server.start()  # first, so that a second agent stops before using the card
            bridge = start_passkeys(card, ui, config)
            try:
                await asyncio.Event().wait()
            finally:
                await server.stop()

        try:
            asyncio.run(serve())
        except AlreadyRunning as exc:
            print(exc, file=sys.stderr)
            return 2
        except KeyboardInterrupt:
            pass
        finally:
            session.lock("agent stopped")
            if bridge is not None:
                bridge.stop()
            if isinstance(ui, TerminalUserInterface):
                ui.restore_terminal()
        return 0

    from PySide6.QtWidgets import QApplication
    from .qt_ui import QtUserInterface

    app = QApplication(sys.argv[:1])
    app.setQuitOnLastWindowClosed(False)
    ui = QtUserInterface(app)
    ui.config = config
    session = Session(card, config, ui)
    server = AgentServer(session, socket_address())
    loop = asyncio.new_event_loop()
    started = threading.Event()
    failure = []

    def serve():
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(server.start())
        except Exception as exc:
            failure.append(exc)
            started.set()
            return
        started.set()
        loop.run_forever()
        loop.run_until_complete(server.stop())

    thread = threading.Thread(target=serve, name="agent-server", daemon=True)
    thread.start()
    started.wait()
    if failure:
        if isinstance(failure[0], AlreadyRunning):
            from .server import ask_running_agent_to_show_settings
            # Started again from a menu or Launchpad: the running agent opens its Settings window
            if ask_running_agent_to_show_settings(socket_address()):
                return 0
        print(failure[0], file=sys.stderr)
        return 2
    server.on_show_settings = ui.request_settings
    ui.removable = appimage_path() is not None or app_bundle() is not None
    first_run = packaged_start(config)
    bridge = start_passkeys(card, ui, config)

    def background(fn):
        threading.Thread(target=fn, daemon=True).start()

    ui.on_lock = lambda: background(lambda: session.lock("locked from the tray"))
    ui.on_unlock = lambda: session.request_unlock("Seedkeeper Agent", force=True)
    ui.on_list_stored = lambda: background(session.show_stored_accounts)
    ui.on_list_credit_cards = lambda: background(session.show_stored_credit_cards)
    ui.on_list_identities = lambda: background(session.show_stored_identities)
    ui.on_list_derived = lambda: background(session.show_derived_accounts)
    ui.on_sync = lambda: background(session.show_sync)
    # the card is read off the GUI thread: it may wait for a passkey request to end
    ui.on_about = lambda: background(lambda: ui.show_about(session.applet_version()))
    ui.on_quit = app.quit
    ui.setup_tray()
    if first_run:
        from PySide6.QtCore import QTimer
        QTimer.singleShot(0, lambda: ui.show_welcome(pcsc_error()))
    try:
        return app.exec()
    finally:
        session.lock("agent stopped")
        if bridge is not None:
            bridge.stop()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)


def packaged_start(config: Config) -> bool:
    """A packaged agent registers itself with the browsers at every start (follows a moved AppImage or app, covers
    browsers installed since), and turns on the start at login once. Returns True on its first start."""
    if not is_frozen():
        return False
    from .install import autostart_enabled, register, set_autostart
    log = logging.getLogger(__name__)
    try:
        register(config.extension_ids)
    except OSError as exc:
        log.error("cannot register with the browsers: %s", exc)
    if config.first_run_done:
        return False
    try:
        if not autostart_enabled():
            set_autostart(True)
    except OSError as exc:
        log.error("cannot turn on the start at login: %s", exc)
    config.first_run_done = True
    config.save()
    return True


def pcsc_error() -> str:
    """Why the smartcard service cannot be used, or '' (shown in the welcome window)."""
    try:
        from smartcard.System import readers
        readers()
        return ""
    except Exception as exc:  # no pcscd on Linux: EstablishContextException
        if sys.platform.startswith("linux"):
            return ("Install it, then restart the agent: 'sudo apt install pcscd' (Debian, Ubuntu), or "
                    "'sudo dnf install pcsc-lite && sudo systemctl enable --now pcscd.socket' (Fedora). "
                    f"({exc})")
        return str(exc)


def cmd_install(args) -> int:
    from .install import register, set_autostart
    config = Config()
    for kind, ids in (("chromium", args.chrome_id), ("firefox", args.firefox_id)):
        config.extension_ids[kind] = list(dict.fromkeys(config.extension_ids[kind] + ids))
    if args.chrome_id or args.firefox_id:
        config.save()  # kept for the registrations a packaged agent makes at each start
    done = register(config.extension_ids, args.all_browsers)
    for browser, location in done.items():
        print(f"{browser}: {location}")
    if not done:
        print("No browser registered: no browser profile found (--all-browsers writes the manifests anyway), or no "
              "extension ID known for it (--chrome-id).")
    if args.autostart:
        for path in set_autostart(True):
            print(f"Autostart: {path}")
    return 0


def cmd_print_manifest(args) -> int:
    """Linux packages: the system-wide manifests, made at build time."""
    from pathlib import Path
    from .install import chromium_manifest, extension_ids, firefox_manifest
    import json
    make = chromium_manifest if args.browser == "chromium" else firefox_manifest
    print(json.dumps(make(Path(args.path), extension_ids()[args.browser]), indent=2))
    return 0


def _self_test_checks():
    """(name, check) pairs: each check raises if that part of the agent cannot be loaded."""
    def sync():
        from . import nostr_sync
        reason = nostr_sync.unavailable_reason()
        if reason:
            raise ImportError(reason)
        sk = nostr_sync.slot_key(b"\x01" * 32)
        event = nostr_sync.sign_event(sk, "self-test", created_at=0)  # coincurve's native secp256k1 (Schnorr)
        if not nostr_sync.verify_event(event, nostr_sync.public_key_hex(sk)):
            raise RuntimeError("Schnorr signature does not verify")
        import certifi  # noqa: F401  (CA certificates of the wss:// relays, missing from python.org's macOS Python)
        if not nostr_sync.ssl_context().cert_store_stats()["x509_ca"]:
            raise RuntimeError("no CA certificate to verify the relays")

    def gui():
        from PySide6 import QtGui, QtWidgets  # noqa: F401

    def card():
        from smartcard import scard  # noqa: F401  (pyscard's native PC/SC module)
        import pysatochip  # noqa: F401

    def words():
        from mnemonic import Mnemonic
        if len(Mnemonic("english").wordlist) != 2048:
            raise RuntimeError("BIP39 word list incomplete")

    def suffixes():
        from . import matching  # falls back to a minimal list if publicsuffixlist or its data is missing
        suffix = matching._PSL.publicsuffix("www.example.co.uk")
        if suffix != "co.uk":
            raise RuntimeError(f"public suffix of www.example.co.uk is {suffix!r}, not 'co.uk'")

    def ipc():
        _self_test_ipc()

    return [("Nostr sync (coincurve, websockets)", sync), ("Qt windows (PySide6)", gui), ("Card (pyscard)", card),
            ("Derived passwords (BIP39 word list)", words), ("Site matching (Public Suffix List)", suffixes),
            ("Shim to agent connection (socket or named pipe)", ipc)]


def _self_test_ipc(timeout: float = 5.0) -> None:
    """The shim reads the agent connection in one thread while writing it in another. Checks, on an echo
    server of the agent's kind (Windows named pipe, Unix socket), that a write goes through while a read
    is pending: with a synchronous Windows pipe handle it waits for the read, and requests stall."""
    import tempfile
    from .framing import SOCKET_HEADER, read_frame, write_frame
    from .shim import connect

    class Echo(asyncio.Protocol):
        def connection_made(self, transport):
            self.transport = transport

        def data_received(self, data):
            self.transport.write(data)

    loop = asyncio.new_event_loop()
    ready = threading.Event()
    tmp = None
    if sys.platform == "win32":
        address = rf"\\.\pipe\seedkeeper-agent-self-test-{os.getpid()}"
    else:
        tmp = tempfile.TemporaryDirectory()
        address = os.path.join(tmp.name, "s")

    async def serve():
        if sys.platform == "win32":
            await loop.start_serving_pipe(Echo, address)
        else:
            await loop.create_unix_server(Echo, address)
        ready.set()

    threading.Thread(target=lambda: (loop.run_until_complete(serve()), loop.run_forever()), daemon=True).start()
    stream = None
    try:
        if not ready.wait(timeout):
            raise RuntimeError("test server did not start")
        stream = connect(address)
        received = []

        def read():
            try:
                received.append(read_frame(stream, SOCKET_HEADER))
            except OSError:
                pass  # connection closed at the end of a failed check

        def write():
            try:
                write_frame(stream, b"ping", SOCKET_HEADER)
            except OSError:
                pass

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        time.sleep(0.3)  # the reader is now blocked on its read
        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        writer.join(timeout)
        reader.join(timeout)
        if writer.is_alive():
            raise RuntimeError("a write waits for the pending read: requests to the agent would stall")
        if received != [b"ping"]:
            raise RuntimeError(f"echo not received ({received!r})")
    finally:
        if stream is not None:
            stream.close()
        loop.call_soon_threadsafe(loop.stop)
        if tmp is not None:
            tmp.cleanup()


def cmd_self_test(args) -> int:
    """Packaging check (build scripts): every optional part is bundled and loads. Exit status 1 if one fails."""
    failed, lines = 0, []
    for name, check in _self_test_checks():
        try:
            check()
            lines.append(f"ok      {name}")
        except Exception as exc:  # any failure: an ImportError, a missing native library or data file...
            failed += 1
            lines.append(f"FAILED  {name}: {type(exc).__name__}: {exc}")
    report = "\n".join(lines) + "\n"
    print(report, end="")
    if args.report:  # Windows: the agent has no console, its output is lost
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(report)
    return 1 if failed else 0


def cmd_uninstall(args) -> int:
    from .install import uninstall
    for path in uninstall():
        print(f"Removed {path}")
    return 0


def cmd_passkeys_setup(args) -> int:
    from .passkeys import setup_udev_rule
    return setup_udev_rule(write=args.write)


def cmd_shim(args) -> int:
    from .shim import main as shim_main
    return shim_main(args.rest)


def main(argv=None) -> int:
    argv = [a for a in (sys.argv[1:] if argv is None else argv) if not a.startswith("-psn_")]  # old macOS Finder
    if sys.stdout is None or sys.stderr is None:  # windowed (packaged) build: argparse and print need streams
        devnull = open(os.devnull, "w")
        sys.stdout = sys.stdout or devnull
        sys.stderr = sys.stderr or devnull
    from .shim import is_native_messaging_launch
    if is_native_messaging_launch(argv):
        from .shim import main as shim_main
        return shim_main(argv)
    if not argv:
        argv = ["run"]

    parser = argparse.ArgumentParser(prog="seedkeeper-agent", description="Seedkeeper Agent " + __version__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the agent")
    run.add_argument("--no-gui", action="store_true", help="no tray or windows; PIN and confirmations in the terminal")
    run.add_argument("--mock-card", nargs="?", const="", default=None, metavar="FILE",
                     help="use a simulated card (development only; secrets stored in plaintext)")
    run.add_argument("--mock-pin", default="123456", help="PIN of the simulated card")
    run.add_argument("--auto-approve-for-tests", action="store_true",
                     help="with --mock-card only: enter the PIN and accept every confirmation automatically")
    run.add_argument("--derive-for-tests", action="store_true",
                     help="with --auto-approve-for-tests only: generate derived passwords")
    run.add_argument("-v", "--verbose", action="store_true")
    run.set_defaults(func=cmd_run)

    for name in ("install", "register"):
        inst = sub.add_parser(name, help="register the native messaging host with browsers (built-in extension IDs, "
                                         "plus the given ones, kept in config.json)")
        inst.add_argument("--chrome-id", action="append", default=[],
                          help="Chromium-family extension ID, e.g. of an unpacked extension (repeatable)")
        inst.add_argument("--firefox-id", action="append", default=[], help="Firefox extension ID (repeatable)")
        inst.add_argument("--all-browsers", action="store_true", help="write manifests even for browsers not found")
        inst.add_argument("--autostart", action="store_true", help="also start the agent at login")
        inst.set_defaults(func=cmd_install)

    manifest = sub.add_parser("print-manifest", help="print a native messaging manifest (Linux packages)")
    manifest.add_argument("browser", choices=("chromium", "firefox"))
    manifest.add_argument("--path", required=True, help="path of the shim executable")
    manifest.set_defaults(func=cmd_print_manifest)

    selftest = sub.add_parser("self-test", help="check that the optional parts load (Nostr sync, Qt, card, data "
                                                 "files): run on a packaged build")
    selftest.add_argument("--report", metavar="FILE", help="also write the result to FILE")
    selftest.set_defaults(func=cmd_self_test)

    uninst = sub.add_parser("uninstall", help="remove native messaging manifests and autostart entry")
    uninst.set_defaults(func=cmd_uninstall)

    setup = sub.add_parser("passkeys-setup",
                           help="Linux: let the agent create the virtual FIDO device used for passkeys")
    setup.add_argument("--write", action="store_true", help="write the udev rule (as root)")
    setup.set_defaults(func=cmd_passkeys_setup)

    shim = sub.add_parser("shim", help="native messaging host (launched by the browser)")
    shim.add_argument("rest", nargs=argparse.REMAINDER)
    shim.set_defaults(func=cmd_shim)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
