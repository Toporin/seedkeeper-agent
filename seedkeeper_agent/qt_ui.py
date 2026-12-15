"""Qt desktop UI: tray icon, PIN window and confirmation dialogs.

Qt must run on the main thread, while requests are handled on worker threads.
Each UI call posts a job to the main thread and waits for its result.
"""

import concurrent.futures
import logging
import threading
from typing import Callable, Optional

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPalette, QPen, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
                               QDoubleSpinBox, QFormLayout, QGroupBox, QHBoxLayout, QHeaderView, QInputDialog,
                               QLabel, QLineEdit, QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton,
                               QRadioButton, QSpinBox, QSystemTrayIcon, QTableWidget, QTableWidgetItem,
                               QTextBrowser, QVBoxLayout, QWidget)

from . import __version__
from .config import APPROVAL_MODES, DEFAULT_SETTINGS, SETTING_HINTS, Config
from .constants import AGENT_DOWNLOAD_URL, EXTENSION_DOWNLOAD_URL, MAX_FIELD_BYTES
from .derivation import (DEFAULT_PASSWORD_LENGTH, DEFAULT_TYPE, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH,
                         describe_length, describe_type, generated_entropy, random_password)
from .paths import agent_kind
from .strength import rating
from .ui import SYNC_INFO, SYNC_TITLE, GeneratorChoice, GeneratorRequest, UserInterface, describe_memory

logger = logging.getLogger(__name__)
audit = logging.getLogger("seedkeeper_agent.audit")

HELP_URL = "https://seedkeeper.io/seedkeeper-agent"
REPOSITORY_URL = "https://github.com/Toporin/Seedkeeper-agent"
LICENSE = "GPL-3.0 license"

STATE_COLORS = {"no-card": "#9e9e9e", "locked": "#e53935", "unlocked": "#43a047", "error": "#fb8c00"}
STATE_TEXT = {"no-card": "No card", "locked": "Card locked", "unlocked": "Card unlocked", "error": "Error"}


def _dot_icon(color: str) -> QIcon:
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setBrush(QColor(color))
    painter.setPen(Qt.NoPen)
    painter.drawEllipse(8, 8, 48, 48)
    painter.end()
    return QIcon(pixmap)


class _Bridge(QObject):
    job = Signal(object, object)

    def __init__(self):
        super().__init__()
        self.job.connect(self._run, Qt.QueuedConnection)

    @Slot(object, object)
    def _run(self, fn, future):
        try:
            future.set_result(fn())
        except Exception as exc:
            future.set_exception(exc)


class PinDialog(QDialog):
    def __init__(self, requester: str, tries_left: Optional[int], error: str):
        super().__init__()
        self.setWindowTitle("Seedkeeper - Unlock card")
        self.setWindowFlag(Qt.WindowStaysOnTopHint)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"<b>{_escape(requester)}</b> needs your Seedkeeper card.<br>"
                                "Enter the card PIN. It is sent only to the card."))
        if error:
            err = QLabel(_escape(error))
            err.setStyleSheet("color: #c62828")
            layout.addWidget(err)
        if tries_left is not None:
            layout.addWidget(QLabel(f"Tries left before the PIN is blocked: {tries_left}"))
        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.Password)
        self.edit.setMaxLength(16)
        layout.addWidget(self.edit)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class ConfirmDialog(QDialog):
    def __init__(self, title: str, text: str, remember_option: bool, warning: bool):
        super().__init__()
        self.setWindowTitle(f"Seedkeeper - {title}")
        self.setWindowFlag(Qt.WindowStaysOnTopHint)
        layout = QVBoxLayout(self)
        label = QLabel(_escape(text).replace("\n", "<br>"))
        label.setWordWrap(True)
        if warning:
            label.setStyleSheet("color: #c62828")
        layout.addWidget(label)
        self.remember = QCheckBox("Remember for this site")
        if remember_option:
            self.remember.setChecked(True)
            layout.addWidget(self.remember)
        buttons = QDialogButtonBox()
        allow = buttons.addButton("Allow", QDialogButtonBox.AcceptRole)
        deny = buttons.addButton("Deny", QDialogButtonBox.RejectRole)
        # Deny is the default: Enter pressed by accident must not leak a password
        deny.setDefault(True)
        allow.setAutoDefault(False)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


def _eye_icon(hidden: bool) -> QIcon:
    """Show/hide password icon: an eye, crossed out while the password is visible."""
    pixmap = QPixmap(32, 32)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    color = QApplication.palette().color(QPalette.WindowText)
    painter.setPen(QPen(color, 2.5))
    painter.setBrush(Qt.NoBrush)
    painter.drawEllipse(3, 9, 26, 14)
    painter.setBrush(color)
    painter.drawEllipse(12, 12, 8, 8)
    if not hidden:
        painter.drawLine(5, 27, 27, 5)
    painter.end()
    return QIcon(pixmap)


class _RenderOptions:
    """Type, character sets, length and words rows of a form (derived and random passwords)."""

    SETS = (("a-z", 1), ("A-Z", 2), ("0-9", 4), ("!#$%...", 8))
    WORDS = (12, 18, 24)

    def __init__(self, form: QFormLayout, ptype: int, length: int, on_change: Callable[[], None]):
        self.form = form
        self.kind = QComboBox()
        self.kind.addItems(["Password", "BIP39 mnemonic"])
        form.addRow("Type:", self.kind)
        self.sets_row = QWidget()
        sets_layout = QHBoxLayout(self.sets_row)
        sets_layout.setContentsMargins(0, 0, 0, 0)
        self.sets = []
        for text, bit in self.SETS:
            box = QCheckBox(text)
            box.setChecked(bool(ptype & bit) if ptype else True)
            sets_layout.addWidget(box)
            self.sets.append((box, bit))
        form.addRow("Characters:", self.sets_row)
        self.length = QSpinBox()
        self.length.setRange(MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH)
        self.length.setValue(length if ptype else DEFAULT_PASSWORD_LENGTH)
        form.addRow("Length:", self.length)
        self.words = QComboBox()
        self.words.addItems([str(w) for w in self.WORDS])
        self.words.setCurrentText(str(length if ptype == 0 else 12))
        form.addRow("Words:", self.words)
        self.kind.setCurrentIndex(1 if ptype == 0 else 0)
        self.kind.currentIndexChanged.connect(on_change)
        for box, _ in self.sets:
            box.toggled.connect(on_change)
        self.length.valueChanged.connect(on_change)
        self.words.currentIndexChanged.connect(on_change)
        self.update_rows()

    @property
    def bip39(self) -> bool:
        return self.kind.currentIndex() == 1

    def mask(self) -> int:
        return sum(bit for box, bit in self.sets if box.isChecked())

    def valid(self) -> bool:
        return self.bip39 or self.mask() != 0

    def ptype(self) -> int:
        return 0 if self.bip39 else self.mask()

    def length_value(self) -> int:
        return int(self.words.currentText()) if self.bip39 else self.length.value()

    def update_rows(self) -> None:
        for widget in (self.length, self.sets_row):
            self.form.setRowVisible(widget, not self.bip39)
        self.form.setRowVisible(self.words, self.bip39)


class GeneratorDialog(QDialog):
    """Random password, or one derived from the master password with its parameters."""

    def __init__(self, request: GeneratorRequest):
        super().__init__()
        self.setWindowTitle("Seedkeeper - New password")
        self.setWindowFlag(Qt.WindowStaysOnTopHint)
        layout = QVBoxLayout(self)
        intro = QLabel(f"<b>{_escape(request.requester)}</b> asks for a new password for "
                       f"<b>{_escape(request.domain)}</b>.")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        self.derived = QRadioButton("Derived from the master password on the card\n"
                                    "(nothing stored on the card; its parameters are kept in an encrypted file)")
        self.random = QRadioButton("Random (stored on the card if you save it)")
        self.derived.setChecked(True)
        layout.addWidget(self.derived)

        self.params = QWidget()
        form = QFormLayout(self.params)
        self.login = QLineEdit(request.login)
        form.addRow("Login:", self.login)
        self.counter = QSpinBox()
        self.counter.setRange(0, 2 ** 31 - 1)
        self.counter.setValue(min(request.counter, 2 ** 31 - 1))
        form.addRow("Counter:", self.counter)
        self.options = _RenderOptions(form, request.ptype, request.length, self._update)
        layout.addWidget(self.params)
        if request.existing:
            layout.addWidget(QLabel("A derived password is already saved for this login: the counter was "
                                    "increased to give a new one."))
        if not request.master_exists:
            note = QLabel("A master password will first be created on the card.")
            note.setWordWrap(True)
            layout.addWidget(note)

        layout.addWidget(self.random)
        self.random_params = QWidget()
        random_form = QFormLayout(self.random_params)
        self.random_options = _RenderOptions(random_form, DEFAULT_TYPE, request.random_length, self._regenerate)
        password_row = QWidget()
        password_layout = QHBoxLayout(password_row)
        password_layout.setContentsMargins(0, 0, 0, 0)
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setMaxLength(MAX_FIELD_BYTES)
        self.password.setMinimumWidth(260)
        self.reveal = self.password.addAction(_eye_icon(hidden=True), QLineEdit.TrailingPosition)
        self.reveal.setToolTip("Show the password")
        self.reveal.triggered.connect(self._toggle_reveal)
        self.password.textChanged.connect(self._password_changed)
        password_layout.addWidget(self.password)
        self.generate = QPushButton("Generate")
        self.generate.setToolTip("Generate a new random password")
        self.generate.setAutoDefault(False)
        self.generate.clicked.connect(self._regenerate)
        password_layout.addWidget(self.generate)
        random_form.addRow("Password:", password_row)
        strength_row = QWidget()
        strength_layout = QHBoxLayout(strength_row)
        strength_layout.setContentsMargins(0, 0, 0, 0)
        self.strength_bar = QProgressBar()
        self.strength_bar.setRange(0, 128)
        self.strength_bar.setTextVisible(False)
        self.strength_bar.setFixedHeight(8)
        self.strength = QLabel("")
        strength_layout.addWidget(self.strength_bar, 1)
        strength_layout.addWidget(self.strength)
        random_form.addRow("Strength:", strength_row)
        layout.addWidget(self.random_params)
        self._generated = ""  # the last generated password, rated by how it was made
        self._bits = 0.0  # entropy of its generation

        self.error = QLabel("")
        self.error.setStyleSheet("color: #c62828")
        layout.addWidget(self.error)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

        for widget in (self.derived, self.random):
            widget.toggled.connect(self._update)
        self._regenerate()

    def _toggle_reveal(self):
        hidden = self.password.echoMode() == QLineEdit.Password
        self.password.setEchoMode(QLineEdit.Normal if hidden else QLineEdit.Password)
        self.reveal.setIcon(_eye_icon(hidden=not hidden))
        self.reveal.setToolTip("Hide the password" if hidden else "Show the password")

    def _regenerate(self):
        """A new random password with the random options (they changed, or Generate)."""
        self.random_options.update_rows()
        if self.random_options.valid():
            self._generated = random_password(self.random_options.ptype(), self.random_options.length_value())
            self._bits = generated_entropy(self.random_options.ptype(), self.random_options.length_value())
            self.password.setText(self._generated)
        self._update()

    def _password_changed(self):
        self._update_strength()
        self._update()

    def _update_strength(self):
        """Rated by how the password was generated (its options); changes typed by the user
        are not rated."""
        bits = self._bits
        note = "" if self.password.text() == self._generated else "; your changes are not rated"
        name, colour = rating(bits)
        self.strength_bar.setValue(min(int(bits), 128))
        self.strength_bar.setStyleSheet(f"QProgressBar::chunk {{ background-color: {colour}; }}")
        self.strength.setText(f'<span style="color: {colour}"><b>{name}</b></span> '
                              f"(about {int(bits)} bits{note})")

    def _update(self):
        self.options.update_rows()
        self.random_options.update_rows()
        derived = self.derived.isChecked()
        self.params.setEnabled(derived)
        self.random_params.setEnabled(not derived)
        if derived:
            error = "" if self.options.valid() else "Choose at least one set of characters."
        elif not self.random_options.valid():
            error = "Choose at least one set of characters."
        elif not self.password.text():
            error = "Enter a password, or click Generate."
        elif len(self.password.text().encode("utf-8")) > MAX_FIELD_BYTES:
            error = f"The password is longer than {MAX_FIELD_BYTES} bytes."
        else:
            error = ""
        self.error.setText(error)
        self.buttons.button(QDialogButtonBox.Ok).setEnabled(not error)

    def choice(self) -> GeneratorChoice:
        if not self.derived.isChecked():
            return GeneratorChoice(derived=False, password=self.password.text())
        return GeneratorChoice(derived=True, login=self.login.text(), counter=self.counter.value(),
                               ptype=self.options.ptype(), length=self.options.length_value())


class StoredObjectsDialog(QDialog):
    """Table of objects stored on the card, read from the secret headers (no secret shown)."""

    def __init__(self, title, columns, rows, counted, empty_text, lines=()):
        super().__init__()
        self.setWindowTitle(f"Seedkeeper - {title}")
        self.resize(640, 420)
        layout = QVBoxLayout(self)
        self.table = None
        layout.addWidget(QLabel(f"<b>Stored on the card</b>: {len(rows)} {counted}"))
        if not rows:
            layout.addWidget(QLabel(empty_text))
        else:
            table = QTableWidget(len(rows), len(columns))
            table.setHorizontalHeaderLabels(columns)
            table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            table.setSelectionBehavior(QAbstractItemView.SelectRows)
            table.verticalHeader().setVisible(False)
            for row, values in enumerate(rows):
                for col, value in enumerate(values):
                    table.setItem(row, col, QTableWidgetItem(value))
            table.setSortingEnabled(True)
            table.sortItems(0, Qt.AscendingOrder)  # enabling sorting alone sorts by the first column descending
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
            table.horizontalHeader().setStretchLastSection(True)
            layout.addWidget(table)
            self.table = table
        for line in lines:
            layout.addWidget(QLabel(line))
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


def _plural(count, word, plural=None):
    return word if count == 1 else (plural or word + "s")


class StoredAccountsDialog(StoredObjectsDialog):
    """Logins stored on the card as Password secrets (no password shown)."""

    COLUMNS = ("Domain", "Login", "Fingerprint")

    def __init__(self, accounts, memory=None):
        super().__init__("Stored password accounts", self.COLUMNS,
                         [(a.domain, a.login, a.fingerprint) for a in accounts], _plural(len(accounts), "account"),
                         "No password is stored on the card yet.", describe_memory(memory))


class StoredCreditCardsDialog(StoredObjectsDialog):
    """Credit cards stored on the card, from their labels (no number, expiry date or code shown)."""

    COLUMNS = ("Cardholder", "Card number", "Description")

    def __init__(self, cards):
        super().__init__("Stored credit cards", self.COLUMNS,
                         [(c.name, c.number, c.descriptor) for c in cards], _plural(len(cards), "credit card"),
                         "No credit card is stored on the card yet.")


class StoredIdentitiesDialog(StoredObjectsDialog):
    """Identities stored on the card, from their labels (no address, phone or birthday shown)."""

    COLUMNS = ("Name", "Email", "Profile")

    def __init__(self, identities):
        super().__init__("Stored identities", self.COLUMNS,
                         [(i.name, i.email, i.label) for i in identities],
                         _plural(len(identities), "identity", "identities"),
                         "No identity is stored on the card yet.")


class DerivedAccountsDialog(QDialog):
    """Derived passwords saved for each master password on the card (no password shown)."""

    COLUMNS = ("Domain", "Login", "Length", "Counter", "Character sets")

    def __init__(self, groups):
        super().__init__()
        self.setWindowTitle("Seedkeeper - Derived password accounts")
        self.resize(760, 420)
        layout = QVBoxLayout(self)
        self.tables = []
        if not groups:
            layout.addWidget(QLabel("There is no master password on the card yet. It is created the first time "
                                    "you choose a derived password in the password generator."))
        for group in groups:
            title = f"<b>Master password {_escape(group.fingerprint)}</b>"
            if group.label:
                title += f" ({_escape(group.label)})"
            title += f": {len(group.entries)} account{'s' if len(group.entries) != 1 else ''}"
            layout.addWidget(QLabel(title))
            if group.error:
                error = QLabel(_escape(group.error))
                error.setWordWrap(True)
                error.setStyleSheet("color: #c62828")
                layout.addWidget(error)
                continue
            if not group.entries:
                layout.addWidget(QLabel("No derived password saved yet."))
                continue
            table = QTableWidget(len(group.entries), len(self.COLUMNS))
            table.setHorizontalHeaderLabels(self.COLUMNS)
            table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            table.setSelectionBehavior(QAbstractItemView.SelectRows)
            table.verticalHeader().setVisible(False)
            for row, e in enumerate(group.entries):
                values = (e.domain, e.login, describe_length(e.ptype, e.length), e.counter, describe_type(e.ptype))
                for col, value in enumerate(values):
                    item = QTableWidgetItem()
                    item.setData(Qt.DisplayRole, value)  # counters sort as numbers
                    table.setItem(row, col, item)
            table.setSortingEnabled(True)
            table.sortItems(0, Qt.AscendingOrder)  # enabling sorting alone sorts by domain descending
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
            table.horizontalHeader().setStretchLastSection(True)
            layout.addWidget(table)
            self.tables.append(table)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class _SyncSignals(QObject):
    progress = Signal(str)
    finished = Signal(object)


class SyncDialog(QDialog):
    """Explains the Nostr sync; Sync runs it in a worker thread and shows its progress."""

    def __init__(self, relays, run):
        super().__init__()
        self.setWindowTitle(f"Seedkeeper - {SYNC_TITLE}")
        self.setWindowFlag(Qt.WindowStaysOnTopHint)
        self.resize(560, 420)
        self._run = run
        self.running = False
        layout = QVBoxLayout(self)
        info = QLabel(_escape(SYNC_INFO).replace("\n", "<br>")
                      + "<br><br>Relays: " + _escape(", ".join(relays)))
        info.setWordWrap(True)
        layout.addWidget(info)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.result = QTextBrowser()  # read-only, selectable; the viewer links open in the browser
        self.result.setOpenExternalLinks(True)
        self.result.setVisible(False)
        layout.addWidget(self.result)
        buttons = QDialogButtonBox()
        self.sync = QPushButton("Sync")
        self.cancel = QPushButton("Cancel")
        buttons.addButton(self.sync, QDialogButtonBox.ActionRole)
        buttons.addButton(self.cancel, QDialogButtonBox.RejectRole)
        # Cancel is the default: Enter pressed by accident must not publish anything
        self.cancel.setDefault(True)
        self.sync.setAutoDefault(False)
        self.sync.clicked.connect(self.start)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.signals = _SyncSignals()
        self.signals.progress.connect(self._progress)
        self.signals.finished.connect(self._finished)

    def start(self):
        if self.running:
            return
        self.running = True
        self.sync.setEnabled(False)
        self.cancel.setEnabled(False)
        self.result.setVisible(False)
        self._set_status("Starting...", "")
        signals = self.signals
        threading.Thread(target=lambda: signals.finished.emit(self._run(signals.progress.emit)),
                         name="sync-now", daemon=True).start()

    def _set_status(self, text, color):
        self.status.setText(_escape(text))
        self.status.setStyleSheet(f"color: {color}" if color else "")

    @Slot(str)
    def _progress(self, text):
        self._set_status(text, "")

    @Slot(object)
    def _finished(self, report):
        self.running = False
        self.report = report
        self.sync.setEnabled(True)
        self.cancel.setEnabled(True)
        self.cancel.setText("Close")
        if report.error:
            self._set_status(report.error, "#c62828")
            return
        if report.conflicts:
            self._set_status("Synchronized, with conflicts: see below.", "#e65100")
        else:
            self._set_status("Synchronized.", "#2e7d32")
        from .ui import describe_sync
        html = _escape(describe_sync(report))
        for _, _, url in report.addresses:
            html = html.replace(_escape(url), f'<a href="{_escape(url)}">{_escape(url)}</a>')
        self.result.setHtml(html.replace("\n", "<br>"))
        self.result.setVisible(True)

    def reject(self):
        if not self.running:  # the worker thread reports to this window: wait for it
            super().reject()


def describe_applet_version(version) -> str:
    """(protocol major, protocol minor, applet major, applet minor) -> e.g. '0.2-0.1'."""
    protocol_major_version, protocol_minor_version, applet_major_version, applet_minor_version = version
    return f"{protocol_major_version}.{protocol_minor_version}-{applet_major_version}.{applet_minor_version}"


class SettingsDialog(QDialog):
    """Tray menu "Settings...": the settings of config.json, start at login, and removal of the browser
    associations and remembered approvals. Nothing is written before "Save changes".

    system: the install module (tests pass a fake): autostart_enabled(), set_autostart(), registered(), register(),
    uninstall(). removable: show "Remove from this computer..." (AppImage and macOS app, which have no uninstaller);
    on_removed is then called, to quit."""

    LABELS = {
        "idle_timeout_minutes": "Lock after inactivity (minutes)",
        "approval_mode": "Confirm password fills",
        "prompt_pin_on_card_insert": "Ask for the PIN when the card is inserted",
        "lock_when_browsers_closed": "Lock when browsers are closed",
        "browsers_closed_grace_seconds": "Delay before locking (seconds)",
        "export_min_interval_seconds": "Minimum delay between password reads (seconds)",
        "export_burst_limit": "Maximum password reads per window",
        "export_burst_window_seconds": "Window of that maximum (seconds)",
        "password_generator_length": "Random password length",
        "shim_autostart_agent": "Start the agent when a browser needs it",
        "nostr_sync": "Sync derived accounts automatically (Nostr)",
        "nostr_relays": "Nostr relays",
        "passkeys": "Passkeys of a Seedkeeper Pro (Linux)",
    }
    RANGES = {
        "idle_timeout_minutes": (0, 1440),
        "browsers_closed_grace_seconds": (0, 3600),
        "export_burst_limit": (1, 10000),
        "export_burst_window_seconds": (1, 86400),
        "password_generator_length": (MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH),
        "export_min_interval_seconds": (0.0, 60.0),
    }

    def __init__(self, config: Config, system=None, removable: bool = False, on_removed=None):
        super().__init__()
        self.config = config
        if system is None:
            from . import install as system
        self.system = system
        self.on_removed = on_removed
        self.setWindowTitle("Seedkeeper - Settings")
        self.clear_associations = False
        self.clear_approvals = False
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.widgets = {}
        for key, default in DEFAULT_SETTINGS.items():
            hint = SETTING_HINTS.get(key, "")
            label = self.LABELS.get(key, key)
            if isinstance(default, bool):
                widget = QCheckBox(label)
                widget.setToolTip(hint)
                form.addRow(widget)
            else:
                if key == "approval_mode":
                    widget = QComboBox()
                    widget.addItems(APPROVAL_MODES)
                elif isinstance(default, int):
                    widget = QSpinBox()
                    widget.setRange(*self.RANGES.get(key, (0, 1_000_000)))
                elif isinstance(default, float):
                    widget = QDoubleSpinBox()
                    widget.setRange(*self.RANGES.get(key, (0.0, 1_000_000.0)))
                    widget.setDecimals(1)
                    widget.setSingleStep(0.5)
                elif isinstance(default, list):
                    widget = QPlainTextEdit()
                    widget.setFixedHeight(widget.fontMetrics().lineSpacing() * 6)
                else:
                    widget = QLineEdit()
                widget.setToolTip(hint)
                row_label = QLabel(label)
                row_label.setToolTip(hint)
                form.addRow(row_label, widget)
            self.widgets[key] = widget
        self.autostart = QCheckBox("Start the agent at login")
        self.autostart.setToolTip("Start the agent when you log in, so that the card is ready before a browser "
                                  "needs it. Without it, a browser starts the agent when it needs it (setting "
                                  "above).")
        self.autostart_was = self._autostart_enabled()
        self.autostart.setChecked(self.autostart_was)
        form.insertRow(0, self.autostart)
        layout.addLayout(form)
        self.set_values(config.settings)

        hosts = QGroupBox("Browser registration")
        hosts_layout = QFormLayout(hosts)
        self.registration_label = QLabel()
        self.registration_label.setWordWrap(True)
        register = QPushButton("Register again")
        register.setToolTip("Write again the files that let browsers start the agent (e.g. for a browser installed "
                            "since).")
        register.clicked.connect(self.register_again)
        hosts_layout.addRow(self.registration_label, register)
        if removable:
            remove = QPushButton("Remove from this computer...")
            remove.setToolTip("Remove the browser registration and the start at login, then quit. Delete the "
                              "application afterwards. Your settings are kept.")
            remove.clicked.connect(self.remove_from_computer)
            hosts_layout.addRow(QLabel("Before deleting the application:"), remove)
        layout.addWidget(hosts)
        self._show_registration()

        stored = QGroupBox("Browsers and approvals")
        stored_layout = QFormLayout(stored)
        self.associations_label = QLabel()
        self.associations_button = QPushButton("Remove all associations")
        self.associations_button.setToolTip("Forget every browser connected to the agent. Each browser must then "
                                            "click Connect in the extension and be accepted again.")
        self.associations_button.clicked.connect(self.remove_associations)
        stored_layout.addRow(self.associations_label, self.associations_button)
        self.approvals_label = QLabel()
        self.approvals_button = QPushButton("Remove all approvals")
        self.approvals_button.setToolTip("Forget every \"Remember for this site\" answer: the first fill of each "
                                         "entry on each site is confirmed again (setting \"first\").")
        self.approvals_button.clicked.connect(self.remove_approvals)
        stored_layout.addRow(self.approvals_label, self.approvals_button)
        layout.addWidget(stored)
        self._show_counts()

        self.status = QLabel("")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        buttons = QHBoxLayout()
        reset = QPushButton("Reset Config")
        reset.setToolTip("Restore the default settings and remove all associations and approvals "
                         "(written when you click Save changes).")
        reset.clicked.connect(self.reset_config)
        save = QPushButton("Save changes")
        save.setDefault(True)
        save.clicked.connect(self.save)
        close = QPushButton("Close")
        close.setToolTip("Close without saving the changes.")
        close.clicked.connect(self.reject)
        buttons.addWidget(reset)
        buttons.addStretch()
        buttons.addWidget(save)
        buttons.addWidget(close)
        layout.addLayout(buttons)

    def set_values(self, settings: dict) -> None:
        for key, widget in self.widgets.items():
            value = settings.get(key, DEFAULT_SETTINGS[key])
            if isinstance(widget, QCheckBox):
                widget.setChecked(bool(value))
            elif isinstance(widget, QComboBox):
                widget.setCurrentText(str(value))
            elif isinstance(widget, (QSpinBox, QDoubleSpinBox)):
                widget.setValue(value)
            elif isinstance(widget, QPlainTextEdit):
                widget.setPlainText("\n".join(value))
            else:
                widget.setText(str(value))

    def values(self) -> dict:
        result = {}
        for key, widget in self.widgets.items():
            if isinstance(widget, QCheckBox):
                result[key] = widget.isChecked()
            elif isinstance(widget, QComboBox):
                result[key] = widget.currentText()
            elif isinstance(widget, QSpinBox):
                result[key] = widget.value()
            elif isinstance(widget, QDoubleSpinBox):
                result[key] = float(widget.value())
            elif isinstance(widget, QPlainTextEdit):
                result[key] = [line.strip() for line in widget.toPlainText().splitlines() if line.strip()]
            else:
                result[key] = widget.text()
        return result

    def _show_counts(self) -> None:
        def describe(count, what, cleared):
            text = f"{count} {what}{'s' if count != 1 else ''}"
            return f"{text}: removed when you save" if cleared and count else text
        self.associations_label.setText(describe(self.config.association_count(), "browser association",
                                                 self.clear_associations))
        self.approvals_label.setText(describe(self.config.approval_count(), "remembered approval",
                                              self.clear_approvals))
        self.associations_button.setEnabled(not self.clear_associations and self.config.association_count() > 0)
        self.approvals_button.setEnabled(not self.clear_approvals and self.config.approval_count() > 0)

    def _autostart_enabled(self) -> bool:
        try:
            return bool(self.system.autostart_enabled())
        except OSError as exc:
            logger.warning("cannot read the login autostart: %s", exc)
            return False

    def _show_registration(self) -> None:
        try:
            browsers = list(self.system.registered())
        except OSError:
            browsers = []
        self.registration_label.setText("Registered for: " + ", ".join(browsers) if browsers else
                                        "Not registered with any browser.")

    def register_again(self) -> None:
        try:
            self.system.register(self.config.extension_ids)
        except OSError as exc:
            QMessageBox.warning(self, "Seedkeeper - Settings", f"Registration failed: {exc}")
        self._show_registration()

    def remove_from_computer(self) -> None:
        if not self.ask("Remove", "Remove the browser registration and the start at login, and quit the agent?\n"
                                  "Your settings and accounts databases are kept."):
            return
        try:
            removed = self.system.uninstall()
        except OSError as exc:
            QMessageBox.warning(self, "Seedkeeper - Settings", f"Removal failed: {exc}")
            return
        audit.info("removed from this computer: %s", ", ".join(removed) or "nothing to remove")
        super().reject()
        if self.on_removed is not None:
            self.on_removed()

    def remove_associations(self) -> None:
        self.clear_associations = True
        self._show_counts()

    def remove_approvals(self) -> None:
        self.clear_approvals = True
        self._show_counts()

    def ask(self, title: str, text: str) -> bool:
        return QMessageBox.question(self, f"Seedkeeper - {title}", text) == QMessageBox.Yes

    def reset_config(self) -> None:
        if not self.ask("Reset Config", "Restore the default settings, and remove all browser associations and "
                                        "remembered approvals?\nNothing is written before you click Save changes."):
            return
        self.set_values(DEFAULT_SETTINGS)
        self.autostart.setChecked(True)
        self.clear_associations = self.clear_approvals = True
        self._show_counts()
        self.status.setText("Default configuration restored in this window: click Save changes to write it.")

    def has_changes(self) -> bool:
        current = {k: self.config.settings.get(k) for k in DEFAULT_SETTINGS}
        return (self.values() != current or self.clear_associations or self.clear_approvals
                or self.autostart.isChecked() != self.autostart_was)

    def save(self) -> None:
        try:
            self.config.apply(self.values(), self.clear_associations, self.clear_approvals)
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "Seedkeeper - Settings", f"The settings were not saved: {exc}")
            return
        if self.autostart.isChecked() != self.autostart_was:
            try:
                self.system.set_autostart(self.autostart.isChecked())
            except OSError as exc:
                QMessageBox.warning(self, "Seedkeeper - Settings", f"Start at login not changed: {exc}")
                return
            audit.info("start at login %s from the tray", "enabled" if self.autostart.isChecked() else "disabled")
        audit.info("settings saved from the tray%s%s", ", associations removed" if self.clear_associations else "",
                    ", approvals removed" if self.clear_approvals else "")
        self.accept()

    def reject(self) -> None:
        if self.has_changes() and not self.ask("Settings", "Close without saving the changes?"):
            return
        super().reject()


class WelcomeDialog(QDialog):
    """First start of a packaged agent: what to do next. pcsc_error: the smartcard service is not reachable
    (Linux without pcscd), with the message to show."""

    def __init__(self, pcsc_error: str = ""):
        super().__init__()
        self.setWindowTitle("Seedkeeper Agent")
        layout = QVBoxLayout(self)
        warning = (f'<p><b>The smartcard service is not running.</b><br>{_escape(pcsc_error)}</p>'
                   if pcsc_error else "")
        self.text = QLabel(
            "<p><b>Seedkeeper Agent is installed.</b></p>"
            "<p>It starts with your session and when a browser needs it. Its icon in the system tray gives the "
            "card's state, the settings, and Quit.</p>"
            f"{warning}"
            "<p>Next: install the <b>Seedkeeper-Browser</b> extension in your browser "
            f'(<a href="{EXTENSION_DOWNLOAD_URL}">{EXTENSION_DOWNLOAD_URL}</a>), click its icon, then '
            "<b>Connect</b>, and accept in the window the agent opens.</p>"
            f'<p>Updates: <a href="{AGENT_DOWNLOAD_URL}">{AGENT_DOWNLOAD_URL}</a></p>')
        self.text.setTextFormat(Qt.RichText)
        self.text.setWordWrap(True)
        self.text.setOpenExternalLinks(True)
        self.text.setTextInteractionFlags(Qt.TextBrowserInteraction)
        layout.addWidget(self.text)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class AboutDialog(QDialog):
    def __init__(self, applet_version=None):
        """applet_version: of the inserted Seedkeeper card (CardBackend.applet_version()), or None."""
        super().__init__()
        self.setWindowTitle("Seedkeeper - About")
        layout = QVBoxLayout(self)
        card = (f"<b>Seedkeeper card applet</b><br>Version {describe_applet_version(applet_version)}<br><br>"
                if applet_version else "")
        kind, location = agent_kind()
        self.text = QLabel(
            f"<b>Seedkeeper Agent</b><br>Version {_escape(__version__)}<br>"
            f"{_escape(kind)}: {_escape(location)}<br><br>{card}"
            f'Help: <a href="{HELP_URL}">{HELP_URL}</a><br>'
            f'Source code: <a href="{REPOSITORY_URL}">{REPOSITORY_URL}</a><br><br>'
            f"License: {LICENSE}")
        self.text.setTextFormat(Qt.RichText)
        self.text.setOpenExternalLinks(True)
        self.text.setTextInteractionFlags(Qt.TextBrowserInteraction)
        layout.addWidget(self.text)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class QtUserInterface(UserInterface):
    def __init__(self, app: QApplication):
        self.app = app
        self._bridge = _Bridge()
        self.tray = None
        self.on_lock: Optional[Callable[[], None]] = None
        self.on_unlock: Optional[Callable[[], None]] = None
        self.on_list_stored: Optional[Callable[[], None]] = None
        self.on_list_credit_cards: Optional[Callable[[], None]] = None
        self.on_list_identities: Optional[Callable[[], None]] = None
        self.on_list_derived: Optional[Callable[[], None]] = None
        self.on_sync: Optional[Callable[[], None]] = None
        self.on_about: Optional[Callable[[], None]] = None  # reads the card, then calls show_about()
        self.config: Optional[Config] = None  # edited by the Settings window
        self.removable = False  # Settings window: offer "Remove from this computer..."
        self.on_quit: Optional[Callable[[], None]] = None
        self._settings_open = False

    def setup_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            logger.warning("no system tray available")
            return
        self.tray = QSystemTrayIcon(_dot_icon(STATE_COLORS["no-card"]))
        self.tray.setToolTip("Seedkeeper Agent - No card")
        menu = QMenu()
        self._status_action = QAction("No card", menu)
        self._status_action.setEnabled(False)
        menu.addAction(self._status_action)
        menu.addSeparator()
        for text, attr in (("Unlock card...", "on_unlock"), ("Lock card", "on_lock"),
                           ("List stored credit card objects", "on_list_credit_cards"),
                           ("List stored identity objects", "on_list_identities"),
                           ("List stored password accounts", "on_list_stored"),
                           ("List derived password accounts", "on_list_derived"),
                           ("Sync login databases...", "on_sync")):
            action = QAction(text, menu)
            action.triggered.connect(lambda checked=False, a=attr: self._callback(a))
            menu.addAction(action)
        menu.addSeparator()
        settings_action = QAction("Settings...", menu)
        settings_action.triggered.connect(self.show_settings)
        menu.addAction(settings_action)
        about_action = QAction("About", menu)
        about_action.triggered.connect(lambda: self.on_about() if self.on_about else self.show_about())
        menu.addAction(about_action)
        quit_action = QAction("Quit", menu)
        quit_action.triggered.connect(lambda: self._callback("on_quit"))
        menu.addAction(quit_action)
        self._menu = menu
        self.tray.setContextMenu(menu)
        self.tray.show()

    def show_settings(self):
        """Tray menu "Settings..." (on the GUI thread)."""
        if self.config is None or self._settings_open:
            return
        self._settings_open = True
        try:
            dialog = SettingsDialog(self.config, removable=self.removable,
                                    on_removed=lambda: self._callback("on_quit"))
            dialog.raise_()
            dialog.activateWindow()
            dialog.exec()
        finally:
            self._settings_open = False

    def request_settings(self):
        """From any thread, without waiting: the agent was started again (menu entry, Launchpad...)."""
        self._bridge.job.emit(self.show_settings, concurrent.futures.Future())

    def show_welcome(self, pcsc_error: str = ""):
        """First start of a packaged agent (GUI thread)."""
        dialog = WelcomeDialog(pcsc_error)
        dialog.raise_()
        dialog.activateWindow()
        dialog.exec()

    def show_about(self, applet_version=None):
        """Tray menu "About", with the version of the inserted card's applet if known."""
        def show():
            dialog = AboutDialog(applet_version)
            dialog.raise_()
            dialog.activateWindow()
            dialog.exec()
        self._call(show)

    def _callback(self, attr):
        fn = getattr(self, attr)
        if fn:
            fn()

    def _call(self, fn):
        if QThread.currentThread() == self.app.thread():  # already on the GUI thread
            return fn()
        future = concurrent.futures.Future()
        self._bridge.job.emit(fn, future)
        return future.result()

    def ask_pin(self, requester, tries_left, error="", cancel=None):
        def show():
            if cancel is not None and cancel.is_set():
                return None
            dialog = PinDialog(requester, tries_left, error)
            if cancel is not None:
                # close the window if the card is removed while it is open
                timer = QTimer(dialog)
                timer.timeout.connect(lambda: cancel.is_set() and dialog.reject())
                timer.start(200)
            dialog.raise_()
            dialog.activateWindow()
            if dialog.exec() == QDialog.Accepted and dialog.edit.text():
                return dialog.edit.text()
            return None
        return self._call(show)

    def confirm(self, title, text, remember_option=False, warning=False, cancel=None):
        def show():
            if cancel is not None and cancel.is_set():
                return False, False
            dialog = ConfirmDialog(title, text, remember_option, warning)
            if cancel is not None:
                # e.g. the browser gave up waiting for a passkey confirmation
                timer = QTimer(dialog)
                timer.timeout.connect(lambda: cancel.is_set() and dialog.reject())
                timer.start(200)
            dialog.raise_()
            dialog.activateWindow()
            accepted = dialog.exec() == QDialog.Accepted
            # Only approvals are remembered: a reflex Deny must not block the site for good
            return accepted, accepted and remember_option and dialog.remember.isChecked()
        return self._call(show)

    def choose(self, title, text, options):
        def show():
            box = QMessageBox()
            box.setWindowTitle(f"Seedkeeper - {title}")
            box.setWindowFlag(Qt.WindowStaysOnTopHint)
            box.setText(text)
            buttons = [box.addButton(option, QMessageBox.AcceptRole) for option in options]
            cancel = box.addButton("Cancel", QMessageBox.RejectRole)
            box.setDefaultButton(buttons[0])
            box.setEscapeButton(cancel)
            box.exec()
            clicked = box.clickedButton()
            return buttons.index(clicked) if clicked in buttons else None
        return self._call(show)

    def ask_generator(self, request):
        def show():
            dialog = GeneratorDialog(request)
            dialog.raise_()
            dialog.activateWindow()
            return dialog.choice() if dialog.exec() == QDialog.Accepted else None
        return self._call(show)

    def show_stored_accounts(self, accounts, memory=None):
        def show():
            dialog = StoredAccountsDialog(accounts, memory)
            dialog.raise_()
            dialog.activateWindow()
            dialog.exec()
        self._call(show)

    def show_stored_credit_cards(self, cards):
        def show():
            dialog = StoredCreditCardsDialog(cards)
            dialog.raise_()
            dialog.activateWindow()
            dialog.exec()
        self._call(show)

    def show_stored_identities(self, identities):
        def show():
            dialog = StoredIdentitiesDialog(identities)
            dialog.raise_()
            dialog.activateWindow()
            dialog.exec()
        self._call(show)

    def show_derived_accounts(self, groups):
        def show():
            dialog = DerivedAccountsDialog(groups)
            dialog.raise_()
            dialog.activateWindow()
            dialog.exec()
        self._call(show)

    def show_sync(self, relays, run):
        def show():
            dialog = SyncDialog(relays, run)
            dialog.raise_()
            dialog.activateWindow()
            dialog.exec()
        self._call(show)

    def ask_text(self, title, text, default=""):
        def show():
            value, ok = QInputDialog.getText(None, f"Seedkeeper - {title}", text, QLineEdit.Normal, default)
            return value if ok else None
        return self._call(show)

    def notify(self, title, text):
        super().notify(title, text)

        def show():
            if self.tray is not None and self.tray.supportsMessages():
                self.tray.showMessage(f"Seedkeeper: {title}", text)
            else:
                QMessageBox.information(None, f"Seedkeeper - {title}", text)
        self._bridge.job.emit(show, concurrent.futures.Future())

    def set_state(self, state, detail=""):
        def update():
            if self.tray is None:
                return
            text = STATE_TEXT.get(state, state) + (f" ({detail})" if detail else "")
            self.tray.setIcon(_dot_icon(STATE_COLORS.get(state, STATE_COLORS["error"])))
            self.tray.setToolTip(f"Seedkeeper Agent - {text}")
            self._status_action.setText(text)
        self._bridge.job.emit(update, concurrent.futures.Future())
