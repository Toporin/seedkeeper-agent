"""Native messaging host launched by the browser.

Relays length-prefixed JSON between the browser (stdin/stdout) and the agent's
local socket. It never decrypts anything: requests and replies are NaCl boxes
between the extension and the agent. One shim runs per browser; a single agent
owns the card and serves them all.
"""

import logging
import os
import shlex
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .config import Config
from .framing import (NATIVE_HEADER, SOCKET_HEADER, FrameError, decode_json, encode_json, read_frame,
                      write_frame)
from .paths import agent_command, app_bundle, runtime_dir, socket_address

logger = logging.getLogger("seedkeeper_agent.shim")

CONNECT_TIMEOUT_SECONDS = 10
AUTOSTART_MIN_INTERVAL_SECONDS = 30


class _SocketStream:
    """Minimal binary stream over a connected Unix socket."""

    def __init__(self, sock: socket.socket):
        self.sock = sock

    def read(self, n):
        return self.sock.recv(n)

    def write(self, data):
        self.sock.sendall(data)

    def flush(self):
        pass

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
            self.sock.close()
        except OSError:
            pass


class _OverlappedPipe:
    """Client end of the agent's named pipe, opened for overlapped I/O. The shim reads the pipe in
    one thread and writes it in another; with a synchronous handle (open()), Windows serialises
    I/O on the handle, so a write waits until the pending read completes, i.e. until the agent
    happens to send something: requests reach the agent late, and an encrypted request can come
    before its key exchange (error 7 in the extension, "Message encryption failed")."""

    def __init__(self, address: str):
        import _winapi
        self._w = _winapi
        self.handle = _winapi.CreateFile(address, _winapi.GENERIC_READ | _winapi.GENERIC_WRITE, 0, _winapi.NULL,
                                         _winapi.OPEN_EXISTING, _winapi.FILE_FLAG_OVERLAPPED, _winapi.NULL)

    def read(self, n: int) -> bytes:
        try:
            ov, _ = self._w.ReadFile(self.handle, n, overlapped=True)
            _, err = ov.GetOverlappedResult(True)
        except (BrokenPipeError, ConnectionResetError):
            return b""  # the agent closed the pipe
        if err in (self._w.ERROR_BROKEN_PIPE, self._w.ERROR_OPERATION_ABORTED):
            return b""  # the agent closed the pipe (reported, not raised, for reads), or close() was called
        return ov.getbuffer()  # ERROR_MORE_DATA: the rest of the message comes with the next read

    def write(self, data: bytes) -> None:
        while data:
            ov, _ = self._w.WriteFile(self.handle, data, overlapped=True)
            written, _ = ov.GetOverlappedResult(True)
            if not written:
                raise BrokenPipeError("nothing written to the agent pipe")
            data = data[written:]

    def flush(self) -> None:
        pass

    def close(self) -> None:
        try:
            self._w.CloseHandle(self.handle)
        except OSError:
            pass


def connect(address: str):
    if sys.platform == "win32":
        return _OverlappedPipe(address)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(address)
    return _SocketStream(sock)


def is_native_messaging_launch(argv) -> bool:
    """Whether a browser started this program as its native messaging host. Chrome passes the caller origin
    (chrome-extension://.../, then --parent-window=... on Windows); Firefox passes the manifest path, then the
    extension ID. Lets a single program (the AppImage) act as both the agent and the shim."""
    if argv and argv[0].startswith("chrome-extension://"):
        return True
    return len(argv) >= 2 and argv[0].lower().endswith(".json") and ("@" in argv[1] or argv[1].startswith("{"))


def _agent_command():
    """The agent, plus SEEDKEEPER_AGENT_ARGS (end-to-end tests: --mock-card ...)."""
    extra = shlex.split(os.environ.get("SEEDKEEPER_AGENT_ARGS", ""))
    bundle = app_bundle()
    if bundle is not None:
        # macOS: started by LaunchServices as its own app, not as a child of the browser
        return ["/usr/bin/open", "-g", "-a", str(bundle)] + (["--args", "run", *extra] if extra else [])
    return agent_command() + extra


def _popen_detached(cmd) -> None:
    kwargs = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    if sys.platform != "win32":
        subprocess.Popen(cmd, start_new_session=True, **kwargs)
        return
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    try:
        # Out of the browser's job object, which kills its processes when the browser closes
        subprocess.Popen(cmd, creationflags=flags | subprocess.CREATE_BREAKAWAY_FROM_JOB, **kwargs)
    except PermissionError:  # the job does not allow breaking away
        subprocess.Popen(cmd, creationflags=flags, **kwargs)


def start_agent(force: bool = False) -> bool:
    """Start the agent detached, at most once every AUTOSTART_MIN_INTERVAL_SECONDS (unless force: the user asked)."""
    stamp = runtime_dir() / "autostart.stamp"
    try:
        stamp.parent.mkdir(parents=True, exist_ok=True)
        if not force and stamp.exists() and time.time() - stamp.stat().st_mtime < AUTOSTART_MIN_INTERVAL_SECONDS:
            return True  # recently started: just wait for it
        stamp.touch()
    except OSError:
        pass
    try:
        _popen_detached(_agent_command())
        return True
    except OSError as exc:
        logger.error("cannot start the agent: %s", exc)
        return False


def connect_or_start(address: str, autostart: bool):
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


# Sent to the browser when the agent becomes reachable again after an interruption.
# The restarted agent has forgotten the session keys: the extension redoes the key exchange.
AGENT_CONNECTED = {"action": "agent-connected"}
# Sent to the browser when the agent goes away: the extension shows the card as locked.
DATABASE_LOCKED = {"action": "database-locked"}
# Sent to the browser when the agent is not reachable (at launch, or after DATABASE_LOCKED): the extension offers
# to start it, which it asks with START_AGENT. Neither is part of the agent protocol.
AGENT_DISCONNECTED = {"action": "agent-disconnected"}
START_AGENT = "start-agent"
RECONNECT_INTERVAL_SECONDS = 1.0
NOT_RUNNING_ERROR_CODE = 1  # DATABASE_NOT_OPENED: the extension shows the card as locked
NOT_RUNNING_MESSAGE = "Seedkeeper Agent is not running"


class Shim:
    """Relays between the browser and the agent, and outlives the agent.

    The browser keeps this process for as long as the extension's port is open. If the
    agent stops or restarts, the shim answers requests itself with an error and retries
    the agent every second, then tells the extension to exchange keys again. It only
    starts the agent at launch (setting shim_autostart_agent), never in the retry loop,
    so the agent can be kept stopped.
    """

    def __init__(self, address: str, hello: dict, browser_in, browser_out, autostart: bool):
        self.address = address
        self.hello = hello
        self.browser_in = browser_in
        self.browser_out = browser_out
        self.autostart = autostart
        self.agent = None
        self._agent_lock = threading.Lock()
        self._out_lock = threading.Lock()
        self.first_attempt_done = threading.Event()

    def send_browser(self, payload: bytes) -> None:
        with self._out_lock:
            write_frame(self.browser_out, payload, NATIVE_HEADER)

    def _connect(self, first: bool):
        if first:
            return connect_or_start(self.address, self.autostart)
        return connect(self.address)

    def agent_loop(self) -> None:
        """Connects to the agent, relays its messages to the browser, reconnects when it goes away."""
        first = True
        while True:
            try:
                agent = self._connect(first)
                write_frame(agent, encode_json(self.hello), SOCKET_HEADER)
            except OSError as exc:
                if first:
                    logger.warning("%s (%s); retrying", NOT_RUNNING_MESSAGE, exc)
                    self.send_browser(encode_json(AGENT_DISCONNECTED))
                agent = None
            if agent is not None:
                with self._agent_lock:
                    self.agent = agent
                if not first:
                    # The extension has seen the agent missing (at launch or after a restart)
                    self.send_browser(encode_json(AGENT_CONNECTED))
            first = False
            self.first_attempt_done.set()

            if agent is not None:
                try:
                    while True:
                        payload = read_frame(agent, SOCKET_HEADER)
                        if payload is None:
                            break
                        self.send_browser(payload)
                except (OSError, FrameError) as exc:
                    logger.debug("agent connection lost: %s", exc)
                with self._agent_lock:
                    self.agent = None
                agent.close()
                logger.warning("Seedkeeper Agent disconnected; waiting for it to come back")
                self.send_browser(encode_json(DATABASE_LOCKED))
                self.send_browser(encode_json(AGENT_DISCONNECTED))
            time.sleep(RECONNECT_INTERVAL_SECONDS)

    def start_agent_request(self) -> None:
        """The user clicked "Start Seedkeeper Agent" in the extension. The agent loop then connects to it
        and sends agent-connected."""
        with self._agent_lock:
            running = self.agent is not None
        if running or start_agent(force=True):
            self.send_browser(encode_json({"action": START_AGENT, "success": "true"}))
        else:
            self.send_browser(encode_json({"action": START_AGENT, "errorCode": NOT_RUNNING_ERROR_CODE,
                                           "error": "Cannot start the Seedkeeper Agent"}))

    def forward(self, payload: bytes) -> None:
        """Browser to agent. Without an agent, answer the request with an error at once:
        the extension waits for a reply to most requests and would hang otherwise."""
        try:
            action = decode_json(payload).get("action", "")
        except (ValueError, FrameError):
            action = ""
        if action == START_AGENT:
            self.start_agent_request()
            return
        with self._agent_lock:
            agent = self.agent
            if agent is not None:
                try:
                    write_frame(agent, payload, SOCKET_HEADER)
                    return
                except OSError as exc:
                    logger.debug("write to agent failed: %s", exc)
        self.send_browser(encode_json({"action": action, "errorCode": NOT_RUNNING_ERROR_CODE,
                                       "error": NOT_RUNNING_MESSAGE}))

    def run(self) -> None:
        threading.Thread(target=self.agent_loop, name="agent", daemon=True).start()
        # Hold the first requests until the first connection attempt (which may start the agent)
        self.first_attempt_done.wait(CONNECT_TIMEOUT_SECONDS + 5)
        try:
            while True:
                payload = read_frame(self.browser_in, NATIVE_HEADER)
                if payload is None:
                    break  # the browser closed the port
                self.forward(payload)
        except (OSError, FrameError) as exc:
            logger.debug("browser connection lost: %s", exc)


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
    hello = {"type": "hello", "origin": origin, "browser": browser_name()}
    shim = Shim(socket_address(), hello, sys.stdin.buffer, sys.stdout.buffer, autostart)
    shim.run()
    # Exit at once: a normal interpreter shutdown aborts (SIGABRT, reported by Ubuntu as a
    # crash) while the agent thread is blocked on its socket.
    sys.stdout.buffer.flush()
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
