"""Qt desktop UI: tray icon, PIN window and confirmation dialogs.

Qt must run on the main thread, while requests are handled on worker threads.
Each UI call posts a job to the main thread and waits for its result.
"""

import concurrent.futures
import logging
from typing import Callable, Optional

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (QApplication, QCheckBox, QDialog, QDialogButtonBox, QInputDialog, QLabel,
                               QLineEdit, QMenu, QMessageBox, QSystemTrayIcon, QVBoxLayout)

from .ui import UserInterface

logger = logging.getLogger(__name__)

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


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class QtUserInterface(UserInterface):
    def __init__(self, app: QApplication):
        self.app = app
        self._bridge = _Bridge()
        self.tray = None
        self.on_lock: Optional[Callable[[], None]] = None
        self.on_unlock: Optional[Callable[[], None]] = None
        self.on_scan: Optional[Callable[[], None]] = None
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
                           ("Index other password entries...", "on_scan")):
            action = QAction(text, menu)
            action.triggered.connect(lambda checked=False, a=attr: self._callback(a))
            menu.addAction(action)
        menu.addSeparator()
        quit_action = QAction("Quit", menu)
        quit_action.triggered.connect(lambda: self._callback("on_quit"))
        menu.addAction(quit_action)
        self._menu = menu
        self.tray.setContextMenu(menu)
        self.tray.show()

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
