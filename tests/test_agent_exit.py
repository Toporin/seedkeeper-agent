"""Stopping the agent with Ctrl+C while a PIN prompt is open leaves the terminal usable."""

import os
import pty
import select
import sys
import termios
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals")


def test_ctrl_c_during_pin_prompt_restores_echo(tmp_path):
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(PYTHONPATH=os.getcwd(), XDG_CONFIG_HOME=str(tmp_path / "cfg"),
                          SEEDKEEPER_AGENT_SOCKET=str(tmp_path / "agent.sock"))
        os.execv(sys.executable, [sys.executable, "-m", "seedkeeper_agent", "run", "--no-gui",
                                  "--mock-card", str(tmp_path / "card.json")])
    out = b""
    end = time.time() + 15
    while b"PIN (" not in out and time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            out += os.read(fd, 4096)
    assert b"PIN (" in out, out
    time.sleep(0.3)
    assert not termios.tcgetattr(fd)[3] & termios.ECHO  # echo off while typing the PIN

    os.write(fd, b"\x03")  # Ctrl+C
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    assert termios.tcgetattr(fd)[3] & termios.ECHO  # echo back on
