"""Local IPC server: one connection per browser shim.

Frames are 4-byte little-endian lengths followed by UTF-8 JSON. The first frame
of a connection is a hello from the shim ({"type": "hello", "origin": ...,
"browser": ...}); every later frame is a keepassxc-protocol request. A second start of the agent (menu entry,
Launchpad...) sends {"type": "show-settings"} instead and closes: the running agent opens its Settings window.

Unix: socket in a 0700 directory, mode 0600. Windows: named pipe (default ACL;
restricting it to the current user is still to do).
"""

import asyncio
import concurrent.futures
import logging
import os
import socket
import sys
from pathlib import Path
from typing import Optional, Set

from .constants import MAX_MESSAGE_SIZE
from .framing import SOCKET_HEADER, FrameError, decode_json, encode_json
from .paths import ensure_private_dir
from .protocol import ProtocolHandler, error_reply
from .constants import ErrorCode
from .session import Session

logger = logging.getLogger(__name__)

POLL_INTERVAL_SECONDS = 1.0


SHOW_SETTINGS = "show-settings"


class AlreadyRunning(Exception):
    pass


class Connection(asyncio.Protocol):
    def __init__(self, server: "AgentServer"):
        self.server = server
        self.transport: Optional[asyncio.Transport] = None
        self.buffer = b""
        self.browser = "Browser"
        self.hello_received = False
        self.client_ids: Set[str] = set()

    def connection_made(self, transport):
        self.transport = transport
        self.server.connections.add(self)
        self.server.update_client_count()

    def connection_lost(self, exc):
        self.server.connections.discard(self)
        self.server.handler.forget_clients(self.client_ids)
        self.server.update_client_count()

    def data_received(self, data: bytes):
        self.buffer += data
        while len(self.buffer) >= SOCKET_HEADER.size:
            (length,) = SOCKET_HEADER.unpack(self.buffer[:SOCKET_HEADER.size])
            if length > MAX_MESSAGE_SIZE:
                logger.warning("oversized frame (%d bytes): closing connection", length)
                self.transport.close()
                return
            end = SOCKET_HEADER.size + length
            if len(self.buffer) < end:
                return
            payload, self.buffer = self.buffer[SOCKET_HEADER.size:end], self.buffer[end:]
            self.frame_received(payload)

    def frame_received(self, payload: bytes):
        try:
            message = decode_json(payload)
        except (ValueError, FrameError):
            self.send(error_reply("", ErrorCode.EMPTY_MESSAGE_RECEIVED, "Malformed message"))
            return
        if not self.hello_received:
            self.hello_received = True
            if message.get("type") == "hello":
                self.browser = describe_browser(message)
                logger.info("connection from %s", self.browser)
                return
            if message.get("type") == SHOW_SETTINGS:
                if self.server.on_show_settings is not None:
                    self.server.on_show_settings()
                self.transport.close()
                return
        client_id = message.get("clientID")
        if isinstance(client_id, str):
            self.client_ids.add(client_id)
        asyncio.ensure_future(self.server.dispatch(self, message))

    def send(self, message: dict):
        if self.transport is None or self.transport.is_closing():
            return
        payload = encode_json(message)
        self.transport.write(SOCKET_HEADER.pack(len(payload)) + payload)


def describe_browser(hello: dict) -> str:
    browser = str(hello.get("browser") or "").strip()[:40]
    origin = str(hello.get("origin") or "")
    if not browser:
        browser = "Firefox" if origin and not origin.startswith("chrome-extension://") else "Browser"
    return browser


class AgentServer:
    def __init__(self, session: Session, address: str):
        self.session = session
        self.address = address
        self.handler = ProtocolHandler(session)
        self.connections: Set[Connection] = set()
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="agent")
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self._server = None
        self._poll_task = None
        self.on_show_settings = None  # called (from the server thread) when the agent is started again
        session.listeners.append(self._on_session_event)

    async def start(self):
        self.loop = asyncio.get_running_loop()
        if sys.platform == "win32":
            if _pipe_alive(self.address):
                raise AlreadyRunning(f"an agent is already listening on {self.address}")
            [self._server] = await self.loop.start_serving_pipe(lambda: Connection(self), self.address)
        else:
            path = Path(self.address)
            ensure_private_dir(path.parent)
            if path.exists():
                if _socket_alive(path):
                    raise AlreadyRunning(f"an agent is already listening on {path}")
                path.unlink()
            old_umask = os.umask(0o177)
            try:
                self._server = await self.loop.create_unix_server(lambda: Connection(self), str(path))
            finally:
                os.umask(old_umask)
            os.chmod(path, 0o600)
        self._poll_task = asyncio.ensure_future(self._poll_loop())
        logger.info("listening on %s", self.address)

    async def stop(self):
        if self._poll_task:
            self._poll_task.cancel()
        for conn in list(self.connections):
            conn.transport.close()
        if self._server is not None:
            self._server.close()
        if sys.platform != "win32":
            try:
                os.unlink(self.address)
            except OSError:
                pass
        self.executor.shutdown(wait=False, cancel_futures=True)

    async def serve_forever(self):
        await self.start()
        try:
            await asyncio.Event().wait()
        finally:
            await self.stop()

    async def dispatch(self, conn: Connection, message: dict):
        reply = await self.loop.run_in_executor(self.executor, self.handler.handle, message, conn.browser)
        if reply is not None:
            conn.send(reply)

    async def _poll_loop(self):
        while True:
            try:
                await self.loop.run_in_executor(self.executor, self.session.poll)
            except Exception:
                logger.exception("poll failed")
            await asyncio.sleep(POLL_INTERVAL_SECONDS)

    def update_client_count(self):
        self.session.set_client_count(len(self.connections))

    def _on_session_event(self, event: str):
        if self.loop is None or self.loop.is_closed():
            return  # e.g. the final lock when the agent stops: no browser left to tell
        self.loop.call_soon_threadsafe(self._broadcast, {"action": event})

    def _broadcast(self, message: dict):
        for conn in list(self.connections):
            conn.send(message)


def _socket_alive(path: Path) -> bool:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(1)
        s.connect(str(path))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _pipe_alive(address: str) -> bool:
    try:
        with open(address, "r+b", buffering=0):
            return True
    except OSError:
        return False


def ask_running_agent_to_show_settings(address: str) -> bool:
    """Second start of the agent: asks the running one to open its Settings window."""
    from .shim import connect  # Unix socket or Windows pipe
    try:
        stream = connect(address)
    except OSError:
        return False
    try:
        payload = encode_json({"type": SHOW_SETTINGS})
        stream.write(SOCKET_HEADER.pack(len(payload)) + payload)
        stream.flush()
        return True
    except OSError:
        return False
    finally:
        stream.close()
