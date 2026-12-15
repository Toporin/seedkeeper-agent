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


def test_sync_dialog():
    result = run_qt("""
import threading
from PySide6.QtWidgets import QPushButton
from seedkeeper_agent.qt_ui import SyncDialog
from seedkeeper_agent.ui import SyncReport
release = threading.Event()
def run(progress):
    progress("Fetching...")
    release.wait(10)
    return SyncReport(lines=["Master password 94e6b209: 2 accounts."], conflicts=["example.com, login 'a': kept"],
                      addresses=[("94e6b209", "naddr1xyz", "https://njump.me/naddr1xyz")])
dialog = SyncDialog(["wss://relay.example"], run)
dialog.show()
out = {"default": dialog.cancel.isDefault(), "info": labels(dialog)}
dialog.sync.click()
deadline = __import__("time").time() + 10
while dialog.status.text() != "Fetching..." and __import__("time").time() < deadline:
    app.processEvents()
out["progress"] = dialog.status.text()
dialog.reject()  # ignored while the sync runs
out["visible_while_running"] = dialog.isVisible()
out["buttons_while_running"] = [dialog.sync.isEnabled(), dialog.cancel.isEnabled()]
release.set()
while dialog.running and __import__("time").time() < deadline:
    app.processEvents()
out["status"] = dialog.status.text()
out["result"] = dialog.result.toPlainText()
out["cancel"] = dialog.cancel.text()
out["html"] = dialog.result.toHtml()
print(json.dumps(out))
""")
    assert result["default"] is True
    assert "wss://relay.example" in result["info"] and "No password is ever stored" in result["info"]
    assert result["progress"] == "Fetching..."
    assert result["visible_while_running"] is True and result["buttons_while_running"] == [False, False]
    assert "conflicts" in result["status"]
    assert "2 accounts" in result["result"] and "kept" in result["result"] and "reset it on the site" in result["result"]
    assert result["cancel"] == "Close"
    assert "naddr1xyz" in result["result"] and 'href="https://njump.me/naddr1xyz"' in result["html"]


def test_about_dialog():
    result = run_qt("""
from seedkeeper_agent.qt_ui import AboutDialog
dialog = AboutDialog()
card = AboutDialog((0, 2, 0, 1))
print(json.dumps({"text": dialog.text.text(), "links": dialog.text.openExternalLinks(), "card": card.text.text()}))
""")
    from seedkeeper_agent import __version__
    text = result["text"]
    assert f"Version {__version__}" in text and "GPL-3.0 license" in text
    assert 'href="https://seedkeeper.io/seedkeeper-agent"' in text
    assert 'href="https://github.com/Toporin/Seedkeeper-agent"' in text
    assert result["links"] is True
    assert "applet" not in text  # no card
    assert "<br>source checkout: " in text  # which copy of the agent (several may be installed)
    assert "<b>Seedkeeper card applet</b><br>Version 0.2-0.1<br>" in result["card"]


def test_generator_random_password():
    result = run_qt("""
from PySide6.QtWidgets import QLineEdit
from seedkeeper_agent.qt_ui import GeneratorDialog
from seedkeeper_agent.ui import GeneratorRequest
dialog = GeneratorDialog(GeneratorRequest("Browser", "example.com", "alice", 0, 15, 16, False, True, 20))
out = {"derived_default": dialog.derived.isChecked(), "random_enabled": dialog.random_params.isEnabled()}
dialog.random.setChecked(True)
first = dialog.password.text()
out["hidden"] = dialog.password.echoMode() == QLineEdit.Password
dialog.reveal.trigger()
out["shown"] = dialog.password.echoMode() == QLineEdit.Normal
out["first_len"] = len(first)
out["strength"] = dialog.strength.text()
dialog.generate.click()
out["regenerated"] = dialog.password.text() != first and len(dialog.password.text()) == 20
dialog.random_options.kind.setCurrentIndex(1)
out["words"] = len(dialog.password.text().split())
out["bip39_strength"] = dialog.strength.text()
dialog.password.setText(dialog.password.text() + " more")
out["edited_strength"] = dialog.strength.text()
dialog.random_options.kind.setCurrentIndex(0)
dialog.random_options.length.setValue(5)  # about 24 bits
out["short_strength"] = dialog.strength.text()
dialog.password.setText("my own edit")
out["choice"] = [dialog.choice().derived, dialog.choice().password]
dialog.password.setText("")
out["ok_empty"] = dialog.buttons.button(dialog.buttons.StandardButton.Ok).isEnabled()
out["error"] = dialog.error.text()
dialog.derived.setChecked(True)
c = dialog.choice()
out["derived_choice"] = [c.derived, c.login, c.ptype, c.length]
print(json.dumps(out))
""")
    assert result["derived_default"] is True and result["random_enabled"] is False
    assert result["hidden"] is True and result["shown"] is True
    assert result["first_len"] == 20 and "excellent" in result["strength"] and "not rated" not in result["strength"]
    assert result["regenerated"] is True
    assert result["words"] == 12 and "about 128 bits" in result["bip39_strength"]
    # edits keep the rating of the generated password, and say so
    assert "about 128 bits; your changes are not rated" in result["edited_strength"]
    assert "poor" in result["short_strength"] and "not rated" not in result["short_strength"]
    assert result["choice"] == [False, "my own edit"]
    assert result["ok_empty"] is False and "Enter a password" in result["error"]
    assert result["derived_choice"] == [True, "alice", 15, 16]


def test_stored_accounts_dialog():
    result = run_qt("""
from seedkeeper_agent.qt_ui import StoredAccountsDialog
from seedkeeper_agent.ui import StoredAccount
dialog = StoredAccountsDialog([StoredAccount("mail.example.com", "bob", "0a1b2c3d"),
                               StoredAccount("github.com", "alice", "94e6b209")],
                              {"nb_secrets": 5, "total_memory": 8192, "free_memory": 6001})
empty = StoredAccountsDialog([])
print(json.dumps({"rows": rows(dialog.table), "labels": labels(dialog), "empty": labels(empty),
                  "empty_table": empty.table is None}))
""")
    assert result["rows"] == [["github.com", "alice", "94e6b209"], ["mail.example.com", "bob", "0a1b2c3d"]]
    assert "2 accounts" in result["labels"]
    assert "Memory available:  6001/8192 bytes" in result["labels"]
    assert "Secrets on the card: 5 (all types)" in result["labels"]
    assert "Memory" not in result["empty"]  # not read: no line
    assert "No password is stored" in result["empty"] and result["empty_table"] is True


def test_settings_dialog(tmp_path):
    path = tmp_path / "config.json"
    result = run_qt(f"""
from seedkeeper_agent.config import Config, DEFAULT_SETTINGS
from seedkeeper_agent.qt_ui import SettingsDialog
config = Config({str(path)!r})
config.add_association("card", "chrome", "key", "Chrome")
config.set_approval("card", "0a1b2c3d", "example.com", "allow")

# every setting has a widget with a hint, filled from the config
dialog = SettingsDialog(config)
hints = all(w.toolTip() for w in dialog.widgets.values())
shown = dialog.values() == {{k: config.settings[k] for k in DEFAULT_SETTINGS}}
unchanged = not dialog.has_changes()

# edits and removals are only written by Save changes
dialog.widgets["idle_timeout_minutes"].setValue(7)
dialog.widgets["approval_mode"].setCurrentText("always")
dialog.widgets["nostr_relays"].setPlainText("wss://one.example\\n\\n wss://two.example ")
dialog.remove_approvals()
staged = labels(dialog)
dialog.ask = lambda title, text: True  # "Close without saving?" -> yes
dialog.reject()
not_written = config.settings["idle_timeout_minutes"] == 15 and config.approval_count() == 1

dialog = SettingsDialog(config)
dialog.widgets["idle_timeout_minutes"].setValue(7)
dialog.widgets["nostr_relays"].setPlainText("wss://one.example\\n\\n wss://two.example ")
dialog.remove_approvals()
dialog.save()
saved = Config({str(path)!r})
after_save = {{"idle": saved.settings["idle_timeout_minutes"], "relays": saved.settings["nostr_relays"],
              "approvals": saved.approval_count(), "associations": saved.association_count()}}

# Reset Config: defaults and both removals, written on save
dialog = SettingsDialog(saved)
dialog.ask = lambda title, text: True
dialog.reset_config()
dialog.save()
reset = Config({str(path)!r})
print(json.dumps({{"hints": hints, "shown": shown, "unchanged": unchanged, "staged": staged,
                   "not_written": not_written, **after_save,
                   "reset": reset.settings == DEFAULT_SETTINGS and reset.association_count() == 0}}))
""")
    assert result["hints"] and result["shown"] and result["unchanged"]
    assert "1 remembered approval: removed when you save" in result["staged"]
    assert "1 browser association" in result["staged"]
    assert result["not_written"]
    assert result["idle"] == 7 and result["relays"] == ["wss://one.example", "wss://two.example"]
    assert result["approvals"] == 0 and result["associations"] == 1
    assert result["reset"]


def test_settings_dialog_start_at_login_and_registration(tmp_path):
    path = tmp_path / "config.json"
    result = run_qt(f"""
from seedkeeper_agent.config import Config
from seedkeeper_agent.qt_ui import SettingsDialog

class FakeSystem:
    def __init__(self):
        self.autostart, self.calls = True, []
    def autostart_enabled(self):
        return self.autostart
    def set_autostart(self, enabled):
        self.calls.append(("autostart", enabled))
        self.autostart = enabled
        return []
    def registered(self):
        return {{"Firefox": "/x"}}
    def register(self, extra):
        self.calls.append(("register", extra))
    def uninstall(self):
        self.calls.append(("uninstall",))
        return []

system = FakeSystem()
config = Config({str(path)!r})
dialog = SettingsDialog(config, system=system)
checked = dialog.autostart.isChecked()
unchanged = not dialog.has_changes()
text = labels(dialog)
dialog.autostart.setChecked(False)
changed = dialog.has_changes()
dialog.register_again()
dialog.save()

removed = []
dialog = SettingsDialog(config, system=system, removable=True, on_removed=lambda: removed.append(True))
dialog.ask = lambda title, text: True
dialog.remove_from_computer()
print(json.dumps({{"checked": checked, "unchanged": unchanged, "changed": changed, "calls": system.calls,
                   "registered": "Registered for: Firefox" in text, "removed": removed}}))
""")
    assert result["checked"] and result["unchanged"] and result["changed"] and result["registered"]
    assert result["calls"] == [["register", {"chromium": [], "firefox": []}], ["autostart", False], ["uninstall"]]
    assert result["removed"] == [True]


def test_welcome_dialog():
    result = run_qt("""
from seedkeeper_agent.qt_ui import WelcomeDialog
first, second = WelcomeDialog(), WelcomeDialog("Install pcscd")
plain, warned = first.text.text(), second.text.text()
print(json.dumps({"plain": "Seedkeeper-Browser" in plain and "not running" not in plain,
                  "warned": "smartcard service is not running" in warned and "Install pcscd" in warned}))
""")
    assert result == {"plain": True, "warned": True}


def test_stored_credit_cards_and_identities_dialogs():
    result = run_qt("""
from seedkeeper_agent.qt_ui import StoredCreditCardsDialog, StoredIdentitiesDialog
from seedkeeper_agent.ui import StoredCreditCard, StoredIdentity
cards = StoredCreditCardsDialog([StoredCreditCard("John Doe", "4111 **** **** 1111", ""),
                                 StoredCreditCard("Ann Lee", "3782 **** **** 0005", "Work")])
one = StoredCreditCardsDialog([StoredCreditCard("John Doe", "4111 **** **** 1111", "")])
ids = StoredIdentitiesDialog([StoredIdentity("Personal", "Jean-Pierre Dupont", "jp.dupont@example.be"),
                              StoredIdentity("Work", "Jean Dupont", "jp@company.be")])
no_cards, no_ids = StoredCreditCardsDialog([]), StoredIdentitiesDialog([])
print(json.dumps({"cards": rows(cards.table), "cards_labels": labels(cards), "one": labels(one),
                  "ids": rows(ids.table), "ids_labels": labels(ids), "titles": [cards.windowTitle(), ids.windowTitle()],
                  "no_cards": labels(no_cards), "no_ids": labels(no_ids),
                  "no_tables": no_cards.table is None and no_ids.table is None}))
""")
    assert result["cards"] == [["Ann Lee", "3782 **** **** 0005", "Work"], ["John Doe", "4111 **** **** 1111", ""]]
    assert "2 credit cards" in result["cards_labels"] and "1 credit card" in result["one"]
    assert result["ids"] == [["Jean Dupont", "jp@company.be", "Work"],
                             ["Jean-Pierre Dupont", "jp.dupont@example.be", "Personal"]]
    assert "2 identities" in result["ids_labels"]
    assert result["titles"] == ["Seedkeeper - Stored credit cards", "Seedkeeper - Stored identities"]
    assert "No credit card is stored" in result["no_cards"] and "No identity is stored" in result["no_ids"]
    assert result["no_tables"]
