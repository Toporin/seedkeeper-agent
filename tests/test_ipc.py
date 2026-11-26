"""Agent socket server and shim, end to end over real pipes."""

import asyncio
import json
import os
import struct
import subprocess
import sys
import threading

import pytest

from seedkeeper_agent.server import AgentServer, AlreadyRunning

from conftest import FakeExtension

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix socket tests")


@pytest.fixture
def running_server(unlocked, tmp_path):
    address = str(tmp_path / "run" / "agent.sock")
    server = AgentServer(unlocked, address)
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def serve():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(server.start())
        ready.set()
        loop.run_forever()
        loop.run_until_complete(server.stop())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert ready.wait(5)
    yield server, address
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)


class ShimProcess:
    """Plays the browser: launches the shim and speaks native messaging to it."""

    def __init__(self, address, tmp_path):
        env = dict(os.environ, SEEDKEEPER_AGENT_SOCKET=address, XDG_CONFIG_HOME=str(tmp_path / "cfg"))
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "seedkeeper_agent.shim", "chrome-extension://abcdefghijklmnop/"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)

    def send(self, message):
        payload = json.dumps(message).encode()
        self.proc.stdin.write(struct.pack("=I", len(payload)) + payload)
        self.proc.stdin.flush()
        return self.read()

    def read(self):
        (length,) = struct.unpack("=I", self.proc.stdout.read(4))
        return json.loads(self.proc.stdout.read(length))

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


def test_shim_exits_when_agent_missing(tmp_path):
    cfg = tmp_path / "cfg" / "seedkeeper-agent"
    cfg.mkdir(parents=True)
    (cfg / "config.json").write_text(json.dumps({"settings": {"shim_autostart_agent": False}}))
    shim = ShimProcess(str(tmp_path / "missing.sock"), tmp_path)
    assert shim.proc.wait(10) == 1


def test_oversized_frame_closes_connection(running_server):
    import socket
    _, address = running_server
    s = socket.socket(socket.AF_UNIX)
    s.connect(address)
    s.sendall(struct.pack("<I", 2 * 1024 * 1024))
    s.settimeout(5)
    assert s.recv(10) == b""


def test_shim_exits_cleanly_when_agent_stops(running_server, tmp_path):
    # Reported: Ctrl+C on the agent made the shim abort (SIGABRT), which Ubuntu shows as a crash.
    server, address = running_server
    shim = ShimProcess(address, tmp_path)
    ext = FakeExtension(shim.send)
    ext.change_public_keys()
    for conn in list(server.connections):  # the agent goes away; the browser keeps stdin open
        server.loop.call_soon_threadsafe(conn.transport.close)
    assert shim.proc.wait(10) == 0
