"""Native messaging host launched by the browser.

Relays length-prefixed JSON between the browser (stdin/stdout) and the agent's
local socket. It never decrypts anything: requests and replies are NaCl boxes
between the extension and the agent. One shim runs per browser; a single agent
owns the card and serves them all.
"""

import logging
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .config import Config
from .framing import NATIVE_HEADER, SOCKET_HEADER, FrameError, encode_json, read_frame, write_frame
from .paths import runtime_dir, socket_address

logger = logging.getLogger("seedkeeper_agent.shim")

CONNECT_TIMEOUT_SECONDS = 10
AUTOSTART_MIN_INTERVAL_SECONDS = 30


class _SocketStream:
    """Minimal binary stream over a connected socket or Windows pipe handle."""

    def __init__(self, sock=None, handle=None):
        self.sock = sock
        self.handle = handle

    def read(self, n):
        return self.sock.recv(n) if self.sock else self.handle.read(n)

    def write(self, data):
        if self.sock:
            self.sock.sendall(data)
        else:
            self.handle.write(data)

    def flush(self):
        if self.handle:
            self.handle.flush()

    def close(self):
        try:
            if self.sock:
                self.sock.shutdown(socket.SHUT_RDWR)
            (self.sock or self.handle).close()
        except OSError:
            pass


def connect(address: str) -> _SocketStream:
    if sys.platform == "win32":
        return _SocketStream(handle=open(address, "r+b", buffering=0))
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(address)
    return _SocketStream(sock=sock)


def _agent_command():
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable).with_name("seedkeeper-agent" + (".exe" if sys.platform == "win32" else ""))
        return [str(exe), "run"]
    return [sys.executable, "-m", "seedkeeper_agent", "run"]


def start_agent() -> bool:
    """Start the agent detached, at most once every AUTOSTART_MIN_INTERVAL_SECONDS."""
    stamp = runtime_dir() / "autostart.stamp"
    try:
        stamp.parent.mkdir(parents=True, exist_ok=True)
        if stamp.exists() and time.time() - stamp.stat().st_mtime < AUTOSTART_MIN_INTERVAL_SECONDS:
            return True  # recently started: just wait for it
        stamp.touch()
    except OSError:
        pass
    kwargs = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    try:
        subprocess.Popen(_agent_command(), **kwargs)
        return True
    except OSError as exc:
        logger.error("cannot start the agent: %s", exc)
        return False


def connect_or_start(address: str, autostart: bool) -> _SocketStream:
    try:
        return connect(address)
    except OSError:
        if not autostart or not start_agent():
            raise
    deadline = time.monotonic() + CONNECT_TIMEOUT_SECONDS
    while True:
        try:
            return connect(address)
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def browser_name() -> str:
    """Best-effort name of the browser that launched us, shown in the agent's dialogs."""
    try:
        comm = Path(f"/proc/{os.getppid()}/comm").read_text().strip().lower()
    except OSError:
        return ""
    for key, name in (("firefox", "Firefox"), ("librewolf", "LibreWolf"), ("brave", "Brave"),
                      ("msedge", "Microsoft Edge"), ("edge", "Microsoft Edge"), ("vivaldi", "Vivaldi"),
                      ("opera", "Opera"), ("chromium", "Chromium"), ("chrome", "Google Chrome")):
        if key in comm:
            return name
    return ""


def relay(src, dst, src_header, dst_header):
    try:
        while True:
            payload = read_frame(src, src_header)
            if payload is None:
                break
            write_frame(dst, payload, dst_header)
    except (OSError, FrameError) as exc:
        logger.debug("relay stopped: %s", exc)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)  # stderr goes to the browser log
    # Chrome passes the caller origin; Firefox passes the manifest path, then the extension ID.
    origin = argv[1] if len(argv) >= 2 and not argv[0].startswith("chrome-extension://") else (argv[0] if argv else "")

    if sys.platform == "win32":
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)

    autostart = bool(Config().settings.get("shim_autostart_agent", True))
    try:
        agent = connect_or_start(socket_address(), autostart)
    except OSError as exc:
        logger.error("Seedkeeper Agent is not running (%s)", exc)
        return 1

    write_frame(agent, encode_json({"type": "hello", "origin": origin, "browser": browser_name()}), SOCKET_HEADER)

    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer

    def upstream():
        relay(stdin, agent, NATIVE_HEADER, SOCKET_HEADER)
        agent.close()  # browser closed the port: unblock the downstream relay

    threading.Thread(target=upstream, daemon=True).start()
    relay(agent, stdout, SOCKET_HEADER, NATIVE_HEADER)  # returns when either side closes
    agent.close()
    # Exit now. A normal interpreter shutdown aborts (SIGABRT, reported by Ubuntu as a crash)
    # when the upstream thread is still blocked reading stdin, e.g. when the agent stops first.
    stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
