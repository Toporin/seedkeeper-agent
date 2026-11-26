"""Card session: lock state, the in-memory site index, and every card operation.

The site index maps secret IDs to sites. It is built from secret labels at unlock,
lives only in this process, and is never sent to the extension: get-logins
returns matching entries without passwords, and get-credential re-checks the
match and exports a single secret.
"""

import collections
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from . import matching
from .card import (CardBackend, CardError, CardFull, CardLocked, CardNotPresent, PinBlocked,
                   WrongPin)
from .config import Config
from .constants import SECRET_TYPE_PASSWORD, ErrorCode
from .secret_format import (PasswordSecret, SecretFormatError, build_label, decode_password_secret,
                            encode_password_secret, parse_label)
from .ui import UserInterface

logger = logging.getLogger(__name__)
audit = logging.getLogger("seedkeeper_agent.audit")

STATE_NO_CARD = "no-card"
STATE_LOCKED = "locked"
STATE_UNLOCKED = "unlocked"

EVENT_LOCKED = "database-locked"
EVENT_UNLOCKED = "database-unlocked"

UNLOCK_PROMPT_DEBOUNCE_SECONDS = 3.0


class AgentError(Exception):
    def __init__(self, code: int, message: str = ""):
        super().__init__(message or str(code))
        self.code = code
        self.message = message


@dataclass
class IndexEntry:
    sid: int
    label: str
    host: str
    login_hint: str
    exact_host: bool
    fingerprint: str
    urls: List[str] = field(default_factory=list)  # known only after an export or a scan
    labelled: bool = True  # False for entries found by the legacy scan


class Session:
    def __init__(self, card: CardBackend, config: Config, ui: UserInterface,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep):
        self.card = card
        self.config = config
        self.ui = ui
        self._clock = clock
        self._sleep = sleep
        self._card_lock = threading.RLock()  # serialises every card command
        self._state_lock = threading.RLock()
        self._unlocking = threading.Lock()
        self._prompt_cancel = threading.Event()  # set to close the PIN prompt in progress
        self._last_prompt = -1e9
        self.state = STATE_NO_CARD
        self._card_id: Optional[str] = None
        self._index: Dict[int, IndexEntry] = {}
        self._last_activity = clock()
        self._export_times = collections.deque()
        self._last_export = -1e9
        self._clients = 0
        self._no_clients_since: Optional[float] = None
        self.listeners: List[Callable[[str], None]] = []

    # ------------------------------------------------------------------ state

    def _set_state(self, state: str, detail: str = "") -> None:
        with self._state_lock:
            old = self.state
            self.state = state
        if state != STATE_LOCKED:
            # A pending PIN prompt belongs to the card session that just ended (card removed,
            # or unlocked another way): close it, so the next insertion opens a fresh one.
            self._prompt_cancel.set()
        self.ui.set_state(state, detail)
        if old == STATE_UNLOCKED and state != STATE_UNLOCKED:
            self._emit(EVENT_LOCKED)
        elif state == STATE_UNLOCKED and old != STATE_UNLOCKED:
            self._emit(EVENT_UNLOCKED)

    def _emit(self, event: str) -> None:
        for listener in list(self.listeners):
            try:
                listener(event)
            except Exception:
                logger.exception("listener failed")

    @property
    def unlocked(self) -> bool:
        return self.state == STATE_UNLOCKED

    def card_id(self) -> str:
        if not self.unlocked or not self._card_id:
            raise AgentError(ErrorCode.DATABASE_NOT_OPENED, "Seedkeeper card is locked")
        return self._card_id

    def touch(self) -> None:
        self._last_activity = self._clock()

    def lock(self, reason: str) -> None:
        with self._card_lock:
            present = False
            try:
                present = self.card.is_present()
                if present:
                    self.card.logout()
            except CardError as exc:
                logger.debug("logout failed: %s", exc)
            self._index.clear()
            self._card_id = None
            self._export_times.clear()
        if self.state != STATE_NO_CARD or present:
            audit.info("locked: %s", reason)
        self._set_state(STATE_LOCKED if present else STATE_NO_CARD, reason)

    def _handle_card_failure(self, exc: CardError) -> AgentError:
        if isinstance(exc, CardNotPresent):
            self.lock("card removed")
            return AgentError(ErrorCode.DATABASE_NOT_OPENED, "Card removed")
        if isinstance(exc, CardLocked):
            self.lock("card session reset (another program may be using the card)")
            return AgentError(ErrorCode.DATABASE_NOT_OPENED, "Card busy or locked: enter the PIN again")
        if isinstance(exc, CardFull):
            return AgentError(ErrorCode.UNKNOWN_ERROR, "Not enough memory left on the card")
        logger.error("card error: %s", exc)
        return AgentError(ErrorCode.UNKNOWN_ERROR, f"Card error: {exc}")

    # ------------------------------------------------------------ monitoring

    def poll(self) -> None:
        """Called about once a second: card presence, idle timeout, closed browsers."""
        try:
            present = self.card.is_present()
        except Exception as exc:
            logger.debug("presence check failed: %r", exc)
            present = False

        if not present and self.state != STATE_NO_CARD:
            self.lock("card removed")
        elif present and self.state == STATE_NO_CARD:
            self._set_state(STATE_LOCKED, "card inserted")
            if self.config.settings["prompt_pin_on_card_insert"]:
                self.request_unlock("Card inserted", force=True)

        now = self._clock()
        if self.unlocked:
            idle = self.config.settings["idle_timeout_minutes"]
            if idle and now - self._last_activity > idle * 60:
                self.lock("idle timeout")
            elif (self.config.settings["lock_when_browsers_closed"] and self._no_clients_since is not None
                  and now - self._no_clients_since > self.config.settings["browsers_closed_grace_seconds"]):
                self._no_clients_since = None
                self.lock("all browsers closed")

    def set_client_count(self, count: int) -> None:
        self._clients = count
        self._no_clients_since = self._clock() if count == 0 else None

    # ---------------------------------------------------------------- unlock

    def request_unlock(self, requester: str, force: bool = False) -> None:
        """Show the PIN window in the background, unless one is already open."""
        if self.state != STATE_LOCKED:
            return
        now = self._clock()
        if not force and now - self._last_prompt < UNLOCK_PROMPT_DEBOUNCE_SECONDS:
            return
        # A cancelled prompt closes within a fraction of a second: wait for it rather than skip
        acquired = self._unlocking.acquire(timeout=2.0) if self._prompt_cancel.is_set() \
            else self._unlocking.acquire(blocking=False)
        if not acquired:
            return
        if self.state != STATE_LOCKED:
            self._unlocking.release()
            return
        self._last_prompt = now
        cancel = self._prompt_cancel = threading.Event()
        threading.Thread(target=self._prompt_unlock, args=(requester, cancel), daemon=True).start()

    def _prompt_unlock(self, requester: str, cancel: threading.Event) -> None:
        try:
            error = ""
            while self.state == STATE_LOCKED and not cancel.is_set():
                with self._card_lock:
                    tries = self.card.pin_tries_left()
                pin = self.ui.ask_pin(requester, tries, error, cancel=cancel)
                if pin is None or cancel.is_set():
                    return  # cancelled by the user, or the card was removed meanwhile
                try:
                    self.unlock_with_pin(pin)
                    return
                except WrongPin as exc:
                    error = f"Wrong PIN: {exc.tries_left} tries left before the PIN is blocked."
                except PinBlocked:
                    self.ui.notify("PIN blocked", "Too many wrong PINs. Unblock the card with its PUK "
                                                  "in Satochip-Utils.")
                    return
                except (CardError, AgentError) as exc:
                    self.ui.notify("Cannot unlock the card", str(exc))
                    return
        finally:
            self._last_prompt = self._clock()
            self._unlocking.release()

    def unlock_with_pin(self, pin: str) -> None:
        with self._card_lock:
            self.card.verify_pin(pin)
            try:
                card_id = self.card.card_id()
                headers = self.card.list_headers()
            except CardError as exc:
                self.card.logout()
                raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Cannot read the card: {exc}") from exc
            self._card_id = card_id
            self._index = {}
            for header in headers:
                if header.type != SECRET_TYPE_PASSWORD:
                    continue
                info = parse_label(header.label)
                if info is None:
                    continue
                self._index[header.sid] = IndexEntry(
                    sid=header.sid, label=header.label, host=matching.normalize_host(info.host),
                    login_hint=info.login_hint, exact_host=info.exact_host, fingerprint=header.fingerprint)
        self.touch()
        audit.info("unlocked: %d site entries indexed", len(self._index))
        self._set_state(STATE_UNLOCKED, f"{len(self._index)} logins")

    def unlabeled_password_count(self) -> int:
        with self._card_lock:
            headers = self._list_headers()
        return sum(1 for h in headers if h.type == SECRET_TYPE_PASSWORD and h.sid not in self._index)

    def _list_headers(self):
        self.card_id()
        try:
            return self.card.list_headers()
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc

    def scan_unlabeled(self) -> int:
        """One-time scan, with consent, of PASSWORD entries not created by the agent:
        exports each one to read its URL field. The result stays in memory."""
        with self._card_lock:
            headers = [h for h in self._list_headers()
                       if h.type == SECRET_TYPE_PASSWORD and h.sid not in self._index]
        if not headers:
            return 0
        accepted, _ = self.ui.confirm(
            "Index other password entries",
            f"{len(headers)} password entries on the card were not created by the Seedkeeper Agent. "
            "To match them with websites, the agent must export each one once to read its URL. "
            "Nothing is written to disk.")
        if not accepted:
            return 0
        added = 0
        for header in headers:
            try:
                with self._card_lock:
                    data, fingerprint = self.card.export_secret(header.sid)
                secret = decode_password_secret(data)
            except SecretFormatError:
                continue
            except CardError as exc:
                raise self._handle_card_failure(exc) from exc
            if fingerprint != header.fingerprint or not secret.urls:
                continue
            parsed = matching.parse_url(secret.urls[0].replace("*.", "", 1))
            if parsed is None:
                continue
            self._index[header.sid] = IndexEntry(
                sid=header.sid, label=header.label, host=parsed.host, login_hint=secret.login,
                exact_host=False, fingerprint=header.fingerprint, urls=secret.urls, labelled=False)
            added += 1
        audit.info("legacy scan: %d entries indexed", added)
        return added

    # ---------------------------------------------------------------- lookups

    def find_logins(self, url: str, submit_url: Optional[str]) -> List[dict]:
        self.card_id()
        self.touch()
        results = []
        for entry in list(self._index.values()):
            match = matching.match_entry(url, submit_url, entry.host, entry.exact_host, entry.urls)
            if match is None:
                continue
            results.append({
                "sid": entry.sid,
                "login": entry.login_hint,
                "name": matching.display_host(entry.host),
                "rank": match.rank,
                "autoFill": match.auto_fill,
                "warnings": match.reasons,
            })
        results.sort(key=lambda r: (-r["rank"], r["login"]))
        return results

    def _rate_limit(self) -> None:
        settings = self.config.settings
        now = self._clock()
        window = settings["export_burst_window_seconds"]
        while self._export_times and now - self._export_times[0] > window:
            self._export_times.popleft()
        if len(self._export_times) >= settings["export_burst_limit"]:
            audit.warning("export burst limit reached: %d exports in %ds", len(self._export_times), window)
            self.ui.notify("Unusual activity",
                           f"{len(self._export_times)} passwords were requested in the last "
                           f"{window // 60} minutes. Further requests are refused for now.")
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Too many password requests")
        wait = settings["export_min_interval_seconds"] - (now - self._last_export)
        if wait > 0:
            self._sleep(wait)
        self._last_export = self._clock()
        self._export_times.append(self._last_export)

    def get_credential(self, sid: int, url: str, submit_url: Optional[str], manual: bool,
                       requester: str) -> PasswordSecret:
        card_id = self.card_id()
        entry = self._index.get(sid)
        if entry is None:
            raise AgentError(ErrorCode.NO_LOGINS_FOUND, "Unknown entry")
        page = matching.parse_url(url)
        match = matching.match_entry(url, submit_url, entry.host, entry.exact_host, entry.urls)
        if page is None or match is None:
            audit.warning("refused: entry %d (%s) requested for non-matching %s", sid, entry.host, url)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry does not match this site")

        approved_by_warning = False
        if not match.auto_fill:
            if not manual:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Automatic fill not allowed here")
            accepted, _ = self.ui.confirm(
                "Fill a password on a less safe page?",
                f"{requester} wants to fill the login '{entry.login_hint}' of "
                f"{matching.display_host(entry.host)} into {matching.display_host(page.host)}.\n"
                f"Reason: {'; '.join(match.reasons)}.", warning=True)
            if not accepted:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Fill cancelled")
            approved_by_warning = True

        if not approved_by_warning:
            self._check_approval(card_id, entry, page.host, requester)

        self._rate_limit()
        try:
            with self._card_lock:
                data, fingerprint = self.card.export_secret(sid)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        self.touch()

        if fingerprint != entry.fingerprint:
            audit.error("refused: entry %d fingerprint %s differs from header %s", sid, fingerprint,
                        entry.fingerprint)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry fingerprint mismatch")
        try:
            secret = decode_password_secret(data)
        except SecretFormatError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Unreadable entry: {exc}") from exc

        if secret.urls:
            primary = matching.parse_url(secret.urls[0].replace("*.", "", 1))
            if primary is None or primary.host != entry.host:
                audit.error("refused: entry %d label host %s differs from its URL %s", sid, entry.host,
                            secret.urls[0])
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry label does not match its URL")
            if matching.match_entry(url, submit_url, None, entry.exact_host, secret.urls) is None:
                audit.error("refused: entry %d URLs do not match %s", sid, url)
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry URL does not match this site")
            entry.urls = secret.urls
        audit.info("exported entry %d (%s) for %s, requested by %s", sid, entry.host, page.host, requester)
        return secret

    def _check_approval(self, card_id: str, entry: IndexEntry, page_host: str, requester: str) -> None:
        mode = self.config.settings["approval_mode"]
        if mode == "never":
            return
        if mode == "first":
            decision = self.config.get_approval(card_id, entry.fingerprint, page_host)
            if decision == "allow":
                return
            if decision == "deny":
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Denied for this site")
        accepted, remember = self.ui.confirm(
            "Allow password fill?",
            f"{requester} requests the password of '{entry.login_hint}' "
            f"for {matching.display_host(page_host)}.",
            remember_option=(mode == "first"))
        if mode == "first" and remember:
            self.config.set_approval(card_id, entry.fingerprint, page_host, "allow" if accepted else "deny")
        if not accepted:
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Fill denied")

    # ------------------------------------------------------------------ save

    def save_login(self, url: str, login: str, password: str, sid: Optional[int],
                   requester: str) -> str:
        card_id = self.card_id()
        page = matching.parse_url(url)
        if page is None or page.scheme not in ("http", "https"):
            raise AgentError(ErrorCode.NO_URL_PROVIDED, "Invalid URL")
        if not password:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, "Empty password")

        old = None
        if sid is not None:
            old = self._index.get(sid)
            if old is None or matching.match_entry(url, None, old.host, old.exact_host, old.urls) is None:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry to update does not match this site")

        secret = PasswordSecret(password=password, login=login or "", url=matching.short_url(url))
        try:
            data = encode_password_secret(secret)
            label = build_label(page.host, login or "")
        except SecretFormatError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, str(exc)) from exc

        site = matching.display_host(page.host)
        if old:
            title, text = "Update password?", f"{requester} wants to update the password of '{login}' on {site}."
        else:
            title, text = "Save new login?", f"{requester} wants to save the login '{login}' for {site}."
        accepted, _ = self.ui.confirm(title, text)
        if not accepted:
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Save cancelled")

        try:
            with self._card_lock:
                new_sid, fingerprint = self.card.import_secret(SECRET_TYPE_PASSWORD, label, data)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        self._index[new_sid] = IndexEntry(sid=new_sid, label=label, host=page.host, login_hint=login or "",
                                          exact_host=False, fingerprint=fingerprint, urls=secret.urls)
        # the user just confirmed this login for this site
        self.config.set_approval(card_id, fingerprint, page.host, "allow")
        self.touch()

        if old is None:
            audit.info("saved entry %d for %s", new_sid, page.host)
            return "created"
        # Update = import, then delete the old secret (the applet cannot edit in place).
        try:
            with self._card_lock:
                deleted = self.card.delete_secret(old.sid)
        except CardError as exc:
            deleted = False
            logger.error("delete of entry %d failed: %s", old.sid, exc)
        if deleted:
            self._index.pop(old.sid, None)
        else:
            self.ui.notify("Old entry kept", f"The new password was saved, but the previous entry for "
                                             f"'{login}' on {site} could not be deleted.")
        audit.info("updated entry %d -> %d for %s", old.sid, new_sid, page.host)
        return "updated"
