"""Command line: run the agent, act as the native messaging shim, or install it."""

import argparse
import asyncio
import logging
import logging.handlers
import sys
import threading

from . import __version__
from .config import Config
from .paths import config_dir, ensure_private_dir, socket_address


def setup_logging(verbose: bool) -> None:
    ensure_private_dir(config_dir())
    handlers = [logging.StreamHandler(sys.stderr),
                logging.handlers.RotatingFileHandler(config_dir() / "agent.log", maxBytes=1_000_000, backupCount=2)]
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
        print(failure[0], file=sys.stderr)
        return 2
    bridge = start_passkeys(card, ui, config)

    def background(fn):
        threading.Thread(target=fn, daemon=True).start()

    ui.on_lock = lambda: background(lambda: session.lock("locked from the tray"))
    ui.on_unlock = lambda: session.request_unlock("Seedkeeper Agent", force=True)
    ui.on_list_stored = lambda: background(session.show_stored_accounts)
    ui.on_list_derived = lambda: background(session.show_derived_accounts)
    ui.on_sync = lambda: background(session.show_sync)
    # the card is read off the GUI thread: it may wait for a passkey request to end
    ui.on_about = lambda: background(lambda: ui.show_about(session.applet_version()))
    ui.on_quit = app.quit
    ui.setup_tray()
    try:
        return app.exec()
    finally:
        session.lock("agent stopped")
        if bridge is not None:
            bridge.stop()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)


def cmd_install(args) -> int:
    from .install import install, set_autostart
    if not args.chrome_id and not args.firefox_id:
        print("Give at least one --chrome-id or --firefox-id", file=sys.stderr)
        return 2
    done = install(args.chrome_id, args.firefox_id, args.all_browsers)
    for browser, location in done.items():
        print(f"{browser}: {location}")
    if not done:
        print("No browser profile found; use --all-browsers to write the manifests anyway.")
    if args.autostart:
        for path in set_autostart(True):
            print(f"Autostart: {path}")
    return 0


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

    inst = sub.add_parser("install", help="register the native messaging host with browsers")
    inst.add_argument("--chrome-id", action="append", default=[], help="Chromium-family extension ID (repeatable)")
    inst.add_argument("--firefox-id", action="append", default=[], help="Firefox extension ID (repeatable)")
    inst.add_argument("--all-browsers", action="store_true", help="write manifests even for browsers not found")
    inst.add_argument("--autostart", action="store_true", help="also start the agent at login")
    inst.set_defaults(func=cmd_install)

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
