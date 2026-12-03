"""TerminalUserInterface in a real pseudo-terminal."""

import os
import pty
import select
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals")

CHILD = r"""
import threading, time
from seedkeeper_agent.ui import TerminalUserInterface
ui = TerminalUserInterface()
print("PIN=" + repr(ui.ask_pin("Chrome", 3)), flush=True)
cancel = threading.Event()
threading.Timer(0.5, cancel.set).start()
print("CANCELLED=" + repr(ui.ask_pin("Card inserted", 3, cancel=cancel)), flush=True)
print("CONFIRM=" + repr(ui.confirm("Save?", "text", remember_option=True)), flush=True)
"""


def run_in_pty(answers, child=CHILD, end=b"CONFIRM="):
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["PYTHONPATH"] = os.getcwd()
        os.execv(sys.executable, [sys.executable, "-c", child])
    out = b""

    def wait_for(token, timeout=10):
        nonlocal out
        end = time.time() + timeout
        while token not in out and time.time() < end:
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    out += os.read(fd, 1024)
                except OSError:
                    break
        return token in out

    for prompt, answer in answers:
        assert wait_for(prompt), out
        time.sleep(0.1)
        os.write(fd, answer)
    wait_for(end)
    os.waitpid(pid, 0)
    return out.decode()


def test_pin_hidden_cancel_and_confirm():
    out = run_in_pty([(b"PIN (3 tries left): ", b"1234\n"), (b"[y/N/a(lways)] ", b"a\n")])
    assert "PIN='1234'" in out
    assert "1234\r\n" not in out.split("PIN='1234'")[0]  # not echoed
    assert "(cancelled)" in out and "CANCELLED=None" in out
    assert "CONFIRM=(True, True)" in out


def test_generator_without_terminal_gives_a_random_password():
    from seedkeeper_agent.ui import GeneratorRequest, TerminalUserInterface
    ui = TerminalUserInterface.__new__(TerminalUserInterface)
    ui._tty, ui._tty_fd, ui._saved_mode = None, None, None
    ui._lock = __import__("threading").Lock()
    choice = ui.ask_generator(GeneratorRequest("t", "example.com", "", 0, 15, 16, False, False))
    assert choice is not None and not choice.derived


GENERATOR_CHILD = r"""
from seedkeeper_agent.ui import GeneratorRequest, TerminalUserInterface
ui = TerminalUserInterface()
request = GeneratorRequest("Chrome", "example.com", "alice", 2, 15, 16, True, False)
print("GEN=" + repr(ui.ask_generator(request)), flush=True)
print("CHOICE=" + repr(ui.choose("Save?", "How?", ["Derived", "Standard"])), flush=True)
print("DONE", flush=True)
"""


def test_generator_and_choice():
    out = run_in_pty([(b"[d] ", b"d\n"), (b"Login [alice]: ", b"\n"), (b"Counter [2]: ", b"5\n"),
                      (b"[15]: ", b"lud\n"), (b"Length (4-64) [16]: ", b"20\n"),
                      (b"Choice [1, empty to cancel]: ", b"2\n")], child=GENERATOR_CHILD, end=b"DONE")
    assert "master password will be created" in out
    assert "GEN=GeneratorChoice(derived=True, password='', login='alice', counter=5, ptype=7, length=20)" in out
    assert "CHOICE=1" in out
