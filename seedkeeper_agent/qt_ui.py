"""Qt desktop UI: tray icon, PIN window and confirmation dialogs.

Qt must run on the main thread, while requests are handled on worker threads.
Each UI call posts a job to the main thread and waits for its result.
"""

import concurrent.futures
import logging
import threading
from typing import Callable, Optional

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
                               QFormLayout, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit, QMenu,
                               QMessageBox, QPushButton, QRadioButton, QSpinBox, QSystemTrayIcon,
                               QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout, QWidget)

from . import __version__
from .derivation import describe_length, describe_type
from .ui import SYNC_INFO, SYNC_TITLE, GeneratorChoice, GeneratorRequest, UserInterface

logger = logging.getLogger(__name__)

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


class GeneratorDialog(QDialog):
    """Random password, or one derived from the master password with its parameters."""

    SETS = (("a-z", 1), ("A-Z", 2), ("0-9", 4), ("!#$%...", 8))
    WORDS = (12, 18, 24)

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
        self.kind = QComboBox()
        self.kind.addItems(["Password", "BIP39 mnemonic"])
        form.addRow("Type:", self.kind)
        sets_row = QWidget()
        sets_layout = QHBoxLayout(sets_row)
        sets_layout.setContentsMargins(0, 0, 0, 0)
        self.sets = []
        for text, bit in self.SETS:
            box = QCheckBox(text)
            box.setChecked(bool(request.ptype & bit) if request.ptype else True)
            sets_layout.addWidget(box)
            self.sets.append((box, bit))
        form.addRow("Characters:", sets_row)
        self.length = QSpinBox()
        self.length.setRange(4, 64)
        self.length.setValue(request.length if request.ptype else 16)
        form.addRow("Length:", self.length)
        self.words = QComboBox()
        self.words.addItems([str(w) for w in self.WORDS])
        self.words.setCurrentText(str(request.length if request.ptype == 0 else 12))
        form.addRow("Words:", self.words)
        self._form = form
        layout.addWidget(self.params)
        if request.existing:
            layout.addWidget(QLabel("A derived password is already saved for this login: the counter was "
                                    "increased to give a new one."))
        if not request.master_exists:
            note = QLabel("A master password will first be created on the card.")
            note.setWordWrap(True)
            layout.addWidget(note)
        layout.addWidget(self.random)

        self.error = QLabel("")
        self.error.setStyleSheet("color: #c62828")
        layout.addWidget(self.error)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

        self.kind.setCurrentIndex(1 if request.ptype == 0 else 0)
        for widget in (self.derived, self.random):
            widget.toggled.connect(self._update)
        self.kind.currentIndexChanged.connect(self._update)
        for box, _ in self.sets:
            box.toggled.connect(self._update)
        self._update()

    def _mask(self) -> int:
        return sum(bit for box, bit in self.sets if box.isChecked())

    def _update(self):
        self.params.setEnabled(self.derived.isChecked())
        bip39 = self.kind.currentIndex() == 1
        for widget in (self.length, self.sets[0][0].parentWidget()):
            self._form.setRowVisible(widget, not bip39)
        self._form.setRowVisible(self.words, bip39)
        ok = not self.derived.isChecked() or bip39 or self._mask() != 0
        self.error.setText("" if ok else "Choose at least one set of characters.")
        self.buttons.button(QDialogButtonBox.Ok).setEnabled(ok)

    def choice(self) -> GeneratorChoice:
        if not self.derived.isChecked():
            return GeneratorChoice(derived=False)
        bip39 = self.kind.currentIndex() == 1
        return GeneratorChoice(derived=True, login=self.login.text(), counter=self.counter.value(),
                               ptype=0 if bip39 else self._mask(),
                               length=int(self.words.currentText()) if bip39 else self.length.value())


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


class AboutDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Seedkeeper - About")
        layout = QVBoxLayout(self)
        self.text = QLabel(
            f"<b>Seedkeeper Agent</b><br>Version {_escape(__version__)}<br><br>"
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
        self.on_list_derived: Optional[Callable[[], None]] = None
        self.on_sync: Optional[Callable[[], None]] = None
        self.on_quit: Optional[Callable[[], None]] = None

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
                           ("List derived password accounts", "on_list_derived"),
                           ("Sync login databases...", "on_sync")):
            action = QAction(text, menu)
            action.triggered.connect(lambda checked=False, a=attr: self._callback(a))
            menu.addAction(action)
        menu.addSeparator()
        about_action = QAction("About", menu)
        about_action.triggered.connect(self.show_about)
        menu.addAction(about_action)
        quit_action = QAction("Quit", menu)
        quit_action.triggered.connect(lambda: self._callback("on_quit"))
        menu.addAction(quit_action)
        self._menu = menu
        self.tray.setContextMenu(menu)
        self.tray.show()

    def show_about(self):
        """Tray menu "About" (on the GUI thread)."""
        dialog = AboutDialog()
        dialog.raise_()
        dialog.activateWindow()
        dialog.exec()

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

    def confirm(self, title, text, remember_option=False, warning=False):
        def show():
            dialog = ConfirmDialog(title, text, remember_option, warning)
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
