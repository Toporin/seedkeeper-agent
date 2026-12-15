"""Agent socket server and shim, end to end over real pipes."""

import asyncio
import json
import os
import select
import struct
import subprocess
import sys
import threading
import time

import pytest

from seedkeeper_agent.server import AgentServer, AlreadyRunning

from conftest import FakeExtension

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix socket tests")


class ServerThread:
    """An agent server on its own event loop, which tests can stop and start again."""

    def __init__(self, session, address):
        self.session, self.address = session, address
        self.server = self.loop = self.thread = None

    def start(self):
        self.server = AgentServer(self.session, self.address)
        self.loop = asyncio.new_event_loop()
        ready = threading.Event()

        def serve():
            asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(self.server.start())
            ready.set()
            self.loop.run_forever()
            self.loop.run_until_complete(self.server.stop())

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        assert ready.wait(5)
        return self

    def stop(self):
        if self.thread is not None:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(5)
            self.thread = None


@pytest.fixture
def server_thread(unlocked, tmp_path):
    st = ServerThread(unlocked, str(tmp_path / "run" / "agent.sock")).start()
    yield st
    st.stop()


@pytest.fixture
def running_server(server_thread):
    return server_thread.server, server_thread.address


class ShimProcess:
    """Plays the browser: launches the shim and speaks native messaging to it."""

    def __init__(self, address, tmp_path, env=None):
        env = dict(os.environ, SEEDKEEPER_AGENT_SOCKET=address, XDG_CONFIG_HOME=str(tmp_path / "cfg"),
                   XDG_RUNTIME_DIR=str(tmp_path / "run"), **(env or {}))
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "seedkeeper_agent.shim", "chrome-extension://abcdefghijklmnop/"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, bufsize=0)  # select() sees every message

    def send(self, message):
        payload = json.dumps(message).encode()
        self.proc.stdin.write(struct.pack("=I", len(payload)) + payload)
        self.proc.stdin.flush()
        return self.read()

    def read(self, timeout=10):
        if not select.select([self.proc.stdout], [], [], timeout)[0]:
            raise TimeoutError("no message from the shim")
        (length,) = struct.unpack("=I", self._read_exact(4))
        return json.loads(self._read_exact(length))

    def _read_exact(self, n):
        data = b""
        while len(data) < n:
            chunk = self.proc.stdout.read(n - len(data))
            if not chunk:
                raise EOFError("shim closed its output")
            data += chunk
        return data

    def close(self):
        self.proc.stdin.close()
        return self.proc.wait(5)


def test_socket_permissions(running_server):
    _, address = running_server
    assert os.stat(address).st_mode & 0o777 == 0o600
    assert os.stat(os.path.dirname(address)).st_mode & 0o777 == 0o700


def test_second_agent_refused(running_server, unlocked):
    _, address = running_server
    with pytest.raises(AlreadyRunning):
        asyncio.run(AgentServer(unlocked, address).start())


def test_shim_roundtrip_and_lock_broadcast(running_server, tmp_path, card):
    server, address = running_server
    shim = ShimProcess(address, tmp_path)
    try:
        ext = FakeExtension(shim.send)
        ext.change_public_keys()
        assert ext.request("get-databasehash")["hash"] == card.card_id()
        ext.associate()
        # The broadcast and the reply may arrive in either order, as with KeePassXC.
        first = ext.request("lock-database")
        second = shim.read()
        actions = sorted(m["action"] for m in (first, second))
        assert actions == ["database-locked", "lock-database"]
        assert {"action": "database-locked"} in (first, second)
    finally:
        assert shim.close() == 0


def test_oversized_frame_closes_connection(running_server):
    import socket
    _, address = running_server
    s = socket.socket(socket.AF_UNIX)
    s.connect(address)
    s.sendall(struct.pack("<I", 2 * 1024 * 1024))
    s.settimeout(5)
    assert s.recv(10) == b""


def no_autostart_config(tmp_path):
    cfg = tmp_path / "cfg" / "seedkeeper-agent"
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "config.json").write_text(json.dumps({"settings": {"shim_autostart_agent": False}}))


def test_shim_survives_agent_restart(server_thread, tmp_path, card):
    no_autostart_config(tmp_path)
    shim = ShimProcess(server_thread.address, tmp_path)
    ext = FakeExtension(shim.send)
    ext.change_public_keys()
    assert ext.request("get-databasehash")["hash"] == card.card_id()

    server_thread.stop()  # e.g. Ctrl+C on the agent
    assert shim.read() == {"action": "database-locked"}
    assert shim.read() == {"action": "agent-disconnected"}
    reply = ext.request("get-databasehash")  # answered by the shim, without waiting
    assert reply["errorCode"] == 1 and "not running" in reply["error"]
    assert shim.proc.poll() is None  # still alive

    server_thread.start()
    assert shim.read() == {"action": "agent-connected"}
    ext.change_public_keys()  # what the extension does on agent-connected
    assert ext.request("get-databasehash")["hash"] == card.card_id()
    assert shim.close() == 0


def test_shim_waits_for_an_agent_started_later(unlocked, tmp_path, card):
    no_autostart_config(tmp_path)
    st = ServerThread(unlocked, str(tmp_path / "late" / "agent.sock"))
    shim = ShimProcess(st.address, tmp_path)
    try:
        assert shim.read() == {"action": "agent-disconnected"}  # the extension then offers to start it
        reply = shim.send({"action": "change-public-keys", "publicKey": "x", "nonce": "x", "clientID": "x"})
        assert reply == {"action": "change-public-keys", "errorCode": 1, "error": "Seedkeeper Agent is not running"}
        st.start()
        assert shim.read() == {"action": "agent-connected"}
        ext = FakeExtension(shim.send)
        ext.change_public_keys()
        assert ext.request("get-databasehash")["hash"] == card.card_id()
    finally:
        assert shim.close() == 0
        st.stop()


def test_shim_exits_cleanly_when_browser_closes_while_agent_down(server_thread, tmp_path):
    # Reported: the shim aborted (SIGABRT, shown by Ubuntu as a crash) around agent shutdown.
    no_autostart_config(tmp_path)
    shim = ShimProcess(server_thread.address, tmp_path)
    FakeExtension(shim.send).change_public_keys()
    server_thread.stop()
    assert shim.read() == {"action": "database-locked"}
    assert shim.read() == {"action": "agent-disconnected"}
    assert shim.close() == 0


def test_shim_start_agent_on_request(tmp_path):
    """The extension's "Start Seedkeeper Agent" button: the shim starts the agent, even with autostart off.
    The agent started here is a real one, with a mock card (SEEDKEEPER_AGENT_ARGS)."""
    no_autostart_config(tmp_path)
    mock = tmp_path / "mock-card.json"
    address = str(tmp_path / "run" / "seedkeeper-agent" / "agent.sock")
    args = f"--no-gui --mock-card {mock} --auto-approve-for-tests"
    shim = ShimProcess(address, tmp_path, env={"SEEDKEEPER_AGENT_ARGS": args})
    try:
        assert shim.read() == {"action": "agent-disconnected"}
        assert shim.send({"action": "start-agent"}) == {"action": "start-agent", "success": "true"}
        assert shim.read(timeout=20) == {"action": "agent-connected"}
        ext = FakeExtension(shim.send)
        ext.change_public_keys()
        assert "hash" in ext.request("get-databasehash")
        # Once connected, start-agent is answered by the shim without starting another agent
        assert shim.send({"action": "start-agent"}) == {"action": "start-agent", "success": "true"}
    finally:
        assert shim.close() == 0
        subprocess.run(["pkill", "-f", str(mock)], check=False)


def test_second_start_asks_for_settings(running_server):
    from seedkeeper_agent.server import ask_running_agent_to_show_settings
    server, address = running_server
    shown = threading.Event()
    server.on_show_settings = shown.set
    assert ask_running_agent_to_show_settings(address)
    assert shown.wait(5)
    assert not ask_running_agent_to_show_settings(address + ".missing")


def test_self_test_detects_a_connection_that_serialises_reads_and_writes(monkeypatch):
    """Windows serialises I/O on a synchronous pipe handle: a write waits for the pending read.
    The self-test (run by the build scripts) must catch a shim connection that behaves so."""
    from seedkeeper_agent import __main__ as main, shim

    real_connect = shim.connect

    class Serialised:
        def __init__(self, address):
            self.inner, self.lock = real_connect(address), threading.Lock()

        def read(self, n):
            with self.lock:
                return self.inner.read(n)

        def write(self, data):
            with self.lock:
                self.inner.write(data)

        def flush(self):
            pass

        def close(self):
            self.inner.close()

    main._self_test_ipc()  # the real connection passes
    monkeypatch.setattr(shim, "connect", Serialised)
    with pytest.raises(RuntimeError, match="requests to the agent would stall"):
        main._self_test_ipc(timeout=1.0)
