"""User interaction for the agent: PIN entry and confirmations.

The PIN is only ever typed into the agent's own UI, never into the browser.
QtUserInterface (qt_ui.py) is the normal desktop UI. TerminalUserInterface is
for development (`run --no-gui`); without a terminal it denies everything.
"""

import atexit
import logging
import os
import select
import threading
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class GeneratorRequest:
    """Shown when the browser asks for a new password on a site (generate-password)."""
    requester: str
    domain: str
    login: str
    counter: int  # the next counter if a derived password is already saved for this login
    ptype: int  # 0: BIP39 mnemonic; 1-15: mask of lowercase (1), uppercase (2), digits (4), symbols (8)
    length: int  # characters, or words for BIP39
    existing: bool  # a derived password is already saved for this domain and login
    master_exists: bool  # False: choosing a derived password creates the master password on the card
    random_length: int = 16  # proposed length of a random password (setting password_generator_length)


@dataclass
class StoredAccount:
    """A Password secret (type 0x90, subtype 0x01) stored on the card (list in the tray menu)."""
    domain: str  # the url field of its label: one or more sites, separated by spaces
    login: str
    fingerprint: str  # secret fingerprint, 8 hex characters


@dataclass
class StoredCreditCard:
    """A credit card secret (type 0xC2) stored on the card, from its label (list in the tray menu)."""
    name: str  # cardholder name
    number: str  # masked, e.g. "4111 **** **** 1111"
    descriptor: str


@dataclass
class StoredIdentity:
    """An identity secret (type 0xC3) stored on the card, from its label (list in the tray menu)."""
    label: str  # profile label, e.g. "Personal"
    name: str  # without the middle name, which is in the secret
    email: str


@dataclass
class DerivedAccounts:
    """Derived passwords saved for one master password on the card (list in the tray menu)."""
    fingerprint: str
    label: str
    entries: list  # DerivedEntry, sorted by domain and login
    error: str = ""  # e.g. the file cannot be read


@dataclass
class SyncReport:
    """Result of "Sync login databases..." (tray menu)."""
    lines: List[str] = field(default_factory=list)  # one per master password
    conflicts: List[str] = field(default_factory=list)  # entries changed on two devices with the same counter
    error: str = ""  # nothing was synchronized, e.g. no card
    # (fingerprint, NIP-19 naddr, web viewer URL) of each database on the relays
    addresses: List[Tuple[str, str, str]] = field(default_factory=list)


SYNC_TITLE = "Sync login databases"
SYNC_INFO = (
    "This sends the database of your derived password accounts to the decentralized Nostr network, and merges "
    "it with the copy already there, so that your other devices with the same Seedkeeper card can fetch it.\n\n"
    "The database is encrypted with a key that only your Seedkeeper card can derive. It contains only the "
    "domain and login of each account, and the counter, length and character sets needed to derive its "
    "password from the master password stored on the card. No password is ever stored in it, even encrypted.\n\n"
    "The Seedkeeper card must be inserted in the reader and unlocked.")


def describe_sync(report: SyncReport) -> str:
    if report.error:
        return report.error
    text = "\n".join(report.lines)
    if report.addresses:
        text += ("\n\nThe encrypted database on the relays, to review what is published with any Nostr tool "
                 "(this address always gives the newest version):")
        for fingerprint, naddr, url in report.addresses:
            text += f"\nMaster password {fingerprint}:\n{naddr}\n{url}"
        text += "\nOpening the link tells that website your IP address and this address."
    if report.conflicts:
        text += ("\n\nSome accounts were changed on two devices before they were synchronized. One version "
                 "of each was kept:\n" + "\n".join(report.conflicts)
                 + "\nIf a site refuses the password of one of these accounts, reset it on the site and "
                   "generate a new derived password.")
    return text


@dataclass
class GeneratorChoice:
    derived: bool  # False: a random password, stored on the card if saved
    login: str = ""
    counter: int = 0
    ptype: int = 15
    length: int = 16
    password: str = ""  # random: the password shown to the user (maybe edited); empty: the agent makes one


def parse_charset_mask(text: str) -> int:
    """'luds' (any order) or a number 1-15."""
    text = text.strip().lower()
    if text.isdigit():
        return int(text)
    bits = {"l": 1, "u": 2, "d": 4, "s": 8}
    if not text or any(c not in bits for c in text):
        raise ValueError("use letters l, u, d, s")
    mask = 0
    for c in text:
        mask |= bits[c]
    return mask


def describe_memory(memory: Optional[dict]) -> List[str]:
    """Lines about the secrets and memory of the card (List stored password accounts)."""
    if not memory:
        return []
    return [f"Secrets on the card: {memory.get('nb_secrets')} (all types)",
            f"Memory available:  {memory.get('free_memory')}/{memory.get('total_memory')} bytes"]


class UserInterface:
    def ask_pin(self, requester: str, tries_left: Optional[int], error: str = "",
                cancel: Optional[threading.Event] = None) -> Optional[str]:
        """Return the PIN, or None if the user cancelled. The prompt must close and
        return None soon after `cancel` is set (e.g. the card was removed)."""
        raise NotImplementedError

    def confirm(self, title: str, text: str, remember_option: bool = False,
                warning: bool = False, cancel: Optional[threading.Event] = None) -> Tuple[bool, bool]:
        """Return (accepted, remember). If `cancel` is set, the prompt closes soon after and
        returns (False, False)."""
        raise NotImplementedError

    def ask_text(self, title: str, text: str, default: str = "") -> Optional[str]:
        raise NotImplementedError

    def choose(self, title: str, text: str, options: List[str]) -> Optional[int]:
        """Index of the chosen option (the first one is the default), or None if cancelled."""
        accepted, _ = self.confirm(title, f"{text}\n{options[0]}")
        return 0 if accepted else None

    def ask_generator(self, request: GeneratorRequest) -> Optional[GeneratorChoice]:
        """Random or derived password, and the derivation parameters. None if cancelled."""
        return GeneratorChoice(derived=False)

    def show_stored_accounts(self, accounts: List[StoredAccount], memory: Optional[dict] = None) -> None:
        """Show the logins stored on the card (no password), and its memory status (dict of
        CardBackend.memory_status(), None if it could not be read)."""
        logger.info("%d password accounts stored on the card", len(accounts))
        for a in accounts:
            logger.info("  %s  %s  %s", a.domain, a.login or "(no login)", a.fingerprint)
        for line in describe_memory(memory):
            logger.info("%s", line)

    def show_stored_credit_cards(self, cards: List[StoredCreditCard]) -> None:
        """Show the credit cards stored on the card, from their labels (no number, date or code)."""
        logger.info("%d credit cards stored on the card", len(cards))
        for c in cards:
            logger.info("  %s  %s  %s", c.name or "(no name)", c.number or "(no digits)", c.descriptor)

    def show_stored_identities(self, identities: List[StoredIdentity]) -> None:
        """Show the identities stored on the card, from their labels (no secret data)."""
        logger.info("%d identities stored on the card", len(identities))
        for i in identities:
            logger.info("  %s  %s  %s", i.label, i.name or "(no name)", i.email or "(no email)")

    def show_derived_accounts(self, groups: List[DerivedAccounts]) -> None:
        """Show the derived password accounts (no password)."""
        from .derivation import describe_length, describe_type
        for group in groups:
            logger.info("master password %s%s: %d derived accounts%s", group.fingerprint,
                        f" ({group.label})" if group.label else "", len(group.entries),
                        f" - {group.error}" if group.error else "")
            for e in group.entries:
                logger.info("  %s  %s  counter %d  %s  %s", e.domain, e.login or "(no login)", e.counter,
                            describe_type(e.ptype), describe_length(e.ptype, e.length))

    def show_sync(self, relays: List[str], run: Callable[[Callable[[str], None]], SyncReport]) -> None:
        """Explain the sync and, if the user accepts, call run(progress) and show its report."""
        accepted, _ = self.confirm(SYNC_TITLE, SYNC_INFO + "\n\nRelays: " + ", ".join(relays))
        if not accepted:
            return
        report = run(lambda text: logger.info("sync: %s", text))
        self.notify(SYNC_TITLE, describe_sync(report))

    def notify(self, title: str, text: str) -> None:
        logger.info("%s: %s", title, text)

    def set_state(self, state: str, detail: str = "") -> None:
        """state is one of 'no-card', 'locked', 'unlocked', 'error'."""


class TerminalUserInterface(UserInterface):
    def __init__(self):
        self._lock = threading.Lock()
        # A terminal is not seekable, so it cannot be opened in text mode "r+":
        # read from the raw descriptor, write through a separate text handle.
        self._saved_mode = None
        try:
            self._tty_fd = os.open("/dev/tty", os.O_RDONLY | os.O_NOCTTY)
            self._tty = open("/dev/tty", "w")
        except OSError:
            self._tty_fd, self._tty = None, None
            return
        import termios
        # A PIN prompt turns echo off. If the agent stops while one is open (Ctrl+C), the
        # prompt's thread never restores it: put the terminal back as we found it on exit.
        self._saved_mode = termios.tcgetattr(self._tty_fd)
        atexit.register(self.restore_terminal)

    def restore_terminal(self) -> None:
        if self._saved_mode is None:
            return
        import termios
        try:
            termios.tcsetattr(self._tty_fd, termios.TCSANOW, self._saved_mode)
        except (OSError, termios.error):
            pass

    def _read_line(self, prompt: str, hidden: bool = False,
                   cancel: Optional[threading.Event] = None) -> Optional[str]:
        """Prompt and read one line. Unlike getpass, it gives up when `cancel` is set."""
        if self._tty is None:
            return None
        import termios
        fd = self._tty_fd
        self._tty.write("\n" + prompt)  # start on a fresh line: log output shares the terminal
        self._tty.flush()
        old = termios.tcgetattr(fd)
        if hidden:
            new = termios.tcgetattr(fd)
            new[3] &= ~termios.ECHO
            termios.tcsetattr(fd, termios.TCSAFLUSH, new)
        data = b""
        try:
            while not data.endswith(b"\n"):
                if cancel is not None and cancel.is_set():
                    self._tty.write("(cancelled)")
                    return None
                ready, _, _ = select.select([fd], [], [], 0.2)
                if ready:
                    chunk = os.read(fd, 1024)  # canonical mode: returns when Enter is pressed
                    if not chunk:
                        return None
                    data += chunk
            return data.decode("utf-8", errors="replace").rstrip("\r\n")
        finally:
            if hidden:
                termios.tcsetattr(fd, termios.TCSAFLUSH, old)
                self._tty.write("\n")
            self._tty.flush()

    def _input(self, prompt: str) -> Optional[str]:
        return self._read_line(prompt)

    def ask_pin(self, requester, tries_left, error="", cancel=None):
        with self._lock:
            if self._tty is None:
                logger.warning("PIN requested by %s but no terminal is available", requester)
                return None
            if error:
                self._tty.write(f"\n{error}")
            tries = f" ({tries_left} tries left)" if tries_left is not None else ""
            pin = self._read_line(f"[Seedkeeper] {requester} needs the card. PIN{tries}: ",
                                  hidden=True, cancel=cancel)
            return pin or None

    def confirm(self, title, text, remember_option=False, warning=False, cancel=None):
        with self._lock:
            prefix = "WARNING - " if warning else ""
            answer = self._read_line(f"[Seedkeeper] {prefix}{title}\n{text}\nAllow? "
                                     f"[y/N{'/a(lways)' if remember_option else ''}] ", cancel=cancel)
            if answer is None:
                logger.warning("Confirmation '%s' denied: no terminal", title)
                return False, False
            answer = answer.strip().lower()
            if remember_option and answer in ("a", "always"):
                return True, True
            return answer in ("y", "yes"), False

    def ask_text(self, title, text, default=""):
        with self._lock:
            answer = self._input(f"[Seedkeeper] {title}\n{text} [{default}]: ")
            if answer is None:
                return None
            return answer.strip() or default

    def choose(self, title, text, options):
        with self._lock:
            lines = "\n".join(f"  {i + 1}. {option}" for i, option in enumerate(options))
            answer = self._input(f"[Seedkeeper] {title}\n{text}\n{lines}\nChoice [1, empty to cancel]: ")
            if answer is None or not answer.strip():
                return None
            try:
                index = int(answer) - 1
            except ValueError:
                return None
            return index if 0 <= index < len(options) else None

    def ask_generator(self, request):
        if self._tty is None:
            return GeneratorChoice(derived=False)  # no terminal: a random password, as before
        with self._lock:
            answer = self._input(f"[Seedkeeper] {request.requester} asks for a new password for {request.domain}.\n"
                                 "Password: [r]andom, or [d]erived from the master password? [d] ")
            if answer is None or answer.strip().lower() in ("c", "cancel"):
                return None
            if answer.strip().lower() in ("r", "random"):
                from .derivation import DEFAULT_TYPE, random_password
                return GeneratorChoice(derived=False, password=random_password(DEFAULT_TYPE, request.random_length))
            if not request.master_exists:
                self._tty.write("A master password will be created on the card.\n")
            login = self._input(f"Login [{request.login}]: ")
            counter = self._input(f"Counter [{request.counter}]: ")
            ptype = self._input(f"Type: 0 = BIP39 mnemonic, or character sets l(ower) u(pper) d(igits) "
                                f"s(ymbols), e.g. luds [{request.ptype}]: ")
            if None in (login, counter, ptype):
                return None
            try:
                ptype_value = parse_charset_mask(ptype) if ptype.strip() else request.ptype
                default_length = request.length if ptype_value == request.ptype else (12 if ptype_value == 0 else 16)
                length = self._input(f"{'Words (12, 18, 24)' if ptype_value == 0 else 'Length (4-64)'} "
                                     f"[{default_length}]: ")
                if length is None:
                    return None
                return GeneratorChoice(derived=True, login=login.strip() or request.login,
                                       counter=int(counter) if counter.strip() else request.counter,
                                       ptype=ptype_value, length=int(length) if length.strip() else default_length)
            except ValueError as exc:
                self._tty.write(f"Invalid value: {exc}\n")
                return None

    def notify(self, title, text):
        super().notify(title, text)
        if self._tty is not None:
            with self._lock:
                self._tty.write(f"[Seedkeeper] {title}: {text}\n")
                self._tty.flush()

    def set_state(self, state, detail=""):
        logger.info("state: %s %s", state, detail)


class ScriptedUserInterface(UserInterface):
    """Deterministic answers, for tests."""

    def __init__(self, pin: Optional[str] = None, accept: bool = True, remember: bool = False):
        self.pin = pin
        self.accept = accept
        self.remember = remember
        self.choice: Optional[int] = 0  # answer to choose()
        # answer to ask_generator(); None: a random password
        self.generator: Optional[Callable[[GeneratorRequest], Optional[GeneratorChoice]]] = None
        self.generator_requests: List[GeneratorRequest] = []
        self.shown_accounts: List[List[DerivedAccounts]] = []
        self.shown_stored: List[List[StoredAccount]] = []
        self.shown_memory: List[Optional[dict]] = []
        self.shown_cards: List[List[StoredCreditCard]] = []
        self.shown_identities: List[List[StoredIdentity]] = []
        self.sync_reports: List[SyncReport] = []
        self.sync_progress: List[str] = []
        self.choices = []
        self.pin_requests = []
        self.confirmations = []
        self.notifications = []
        self.states = []

    def ask_pin(self, requester, tries_left, error="", cancel=None):
        self.pin_requests.append((requester, tries_left, error))
        return self.pin

    def confirm(self, title, text, remember_option=False, warning=False, cancel=None):
        self.confirmations.append((title, text, warning))
        return self.accept, (self.accept and self.remember and remember_option)

    def ask_text(self, title, text, default=""):
        return default if self.accept else None

    def choose(self, title, text, options):
        self.choices.append((title, text, list(options)))
        return self.choice

    def ask_generator(self, request):
        self.generator_requests.append(request)
        if self.generator is None:
            return GeneratorChoice(derived=False)
        return self.generator(request)

    def show_stored_accounts(self, accounts, memory=None):
        self.shown_stored.append(accounts)
        self.shown_memory.append(memory)

    def show_stored_credit_cards(self, cards):
        self.shown_cards.append(cards)

    def show_stored_identities(self, identities):
        self.shown_identities.append(identities)

    def show_derived_accounts(self, groups):
        self.shown_accounts.append(groups)

    def show_sync(self, relays, run):
        self.confirmations.append((SYNC_TITLE, SYNC_INFO, False))
        if self.accept:
            self.sync_reports.append(run(self.sync_progress.append))

    def notify(self, title, text):
        self.notifications.append((title, text))

    def set_state(self, state, detail=""):
        self.states.append(state)
