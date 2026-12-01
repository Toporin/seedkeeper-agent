"""Qt windows, built offscreen (no display needed). Each check runs in its own Python process:
Qt starts threads, and the terminal tests later fork() a pseudo-terminal child, which is
unsafe in a multi-threaded process."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets")

ROOT = Path(__file__).resolve().parent.parent


def run_qt(code: str):
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen", PYTHONPATH=str(ROOT))
    prelude = ("import json\nfrom PySide6.QtWidgets import QApplication, QLabel\napp = QApplication([])\n"
               "from seedkeeper_agent.qt_ui import DerivedAccountsDialog\n"
               "from seedkeeper_agent.derived_store import DerivedEntry\n"
               "from seedkeeper_agent.ui import DerivedAccounts\n"
               "def rows(t):\n"
               "    return [[t.item(r, c).text() for c in range(t.columnCount())] for r in range(t.rowCount())]\n"
               "def labels(d):\n"
               "    return ' '.join(w.text() for w in d.findChildren(QLabel))\n")
    out = subprocess.run([sys.executable, "-c", prelude + code], env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_derived_accounts_dialog():
    result = run_qt("""
groups = [
    DerivedAccounts("94e6b209", "Seedkeeper-agent-master-password", [
        DerivedEntry("b.org", "bob", 2, 0, 24), DerivedEntry("example.com", "alice", 10, 7, 20)]),
    DerivedAccounts("0a1b2c3d", "other", [], error="The file cannot be read"),
]
dialog = DerivedAccountsDialog(groups)
[table] = dialog.tables
shown = rows(table)
table.sortItems(3)
print(json.dumps({"rows": shown, "first_counter": table.item(0, 3).text(), "labels": labels(dialog)}))
""")
    assert result["rows"] == [["b.org", "bob", "24 words", "2", "BIP39 mnemonic"],
                              ["example.com", "alice", "20 characters", "10", "a-z A-Z 0-9"]]
    assert result["first_counter"] == "2"  # counters sort as numbers: 2 before 10
    assert "94e6b209" in result["labels"] and "cannot be read" in result["labels"]


def test_derived_accounts_dialog_without_master_password():
    result = run_qt("""
dialog = DerivedAccountsDialog([])
print(json.dumps({"tables": len(dialog.tables), "labels": labels(dialog)}))
""")
    assert result["tables"] == 0 and "no master password" in result["labels"]
