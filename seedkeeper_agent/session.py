"""Card session: lock state, the in-memory site index, and every card operation.

The site index maps secret IDs to sites. It is built at unlock from the headers of
Password secrets with subtype 0x01, whose label holds descriptor, login and url (see
secret_format.py), so no password is exported to build it. It lives only in this
process and is never sent to the extension: get-logins returns matching entries
without passwords, and get-credential re-checks the match and exports a single secret.
"""

import collections
import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from . import matching
from .card import (CardBackend, CardError, CardFull, CardLocked, CardNotPresent, CardReset, PinBlocked,
                   WrongPin)
from .config import Config
from .constants import SECRET_TYPE_PASSWORD, ErrorCode
from .secret_format import (SUBTYPE_LABEL_WITH_META, LabelMeta, SecretFormatError, decode_password, encode_label,
                            encode_password)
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
    meta: LabelMeta
    fingerprint: str

    @property
    def urls(self) -> List[str]:
        return self.meta.url.split()

    @property
    def login(self) -> str:
        return self.meta.login

    @property
    def site(self) -> str:
        """Display name: the descriptor, or the first domain of the url field."""
        if self.meta.descriptor:
            return self.meta.descriptor
        parsed = matching.parse_url(self.urls[0].replace("*.", "", 1)) if self.urls else None
        return matching.display_host(parsed.host) if parsed else self.meta.url


@dataclass
class Credential:
    login: str
    password: str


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
        self._burst_notified = False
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
        if isinstance(exc, CardReset):
            # The reset logged the PIN out on the card: ask for it again right away
            self.lock("card reset by another program")
            self.request_unlock("Card reset by another program", force=True)
            return AgentError(ErrorCode.DATABASE_NOT_OPENED,
                              "The card was reset by another program (e.g. Satochip-Utils): enter the PIN again")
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
                except Exception as exc:  # never let the PIN prompt thread die silently
                    logger.exception("unlock failed")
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
            ignored = 0
            for header in headers:
                if header.type != SECRET_TYPE_PASSWORD:
                    continue
                meta = header.meta
                # Only Password secrets with subtype 0x01 and a url can be matched with sites.
                # The default subtype (login and url inside the secret) is deprecated.
                if meta is None or not meta.url.strip():
                    ignored += 1
                    continue
                self._index[header.sid] = IndexEntry(sid=header.sid, meta=meta, fingerprint=header.fingerprint)
        self.touch()
        audit.info("unlocked: %d site entries indexed", len(self._index))
        if ignored:
            logger.info("%d password entries ignored: deprecated format, or no website in their label", ignored)
        self._set_state(STATE_UNLOCKED, f"{len(self._index)} logins")

    # ---------------------------------------------------------------- lookups

    def find_logins(self, url: str, submit_url: Optional[str]) -> List[dict]:
        self.card_id()
        self.touch()
        results = []
        for entry in list(self._index.values()):
            match = matching.match_entry(url, submit_url, entry.urls)
            if match is None:
                continue
            results.append({
                "sid": entry.sid,
                "login": entry.login,
                "name": entry.site,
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
            wait_minutes = max(1, round((window - (now - self._export_times[0])) / 60))
            message = (f"{len(self._export_times)} passwords were exported from the card in the last "
                       f"{max(1, window // 60)} minutes. Further requests are refused for about "
                       f"{wait_minutes} minute{'s' if wait_minutes > 1 else ''}.")
            if not self._burst_notified:  # once per burst, not on every refused request
                self._burst_notified = True
                audit.warning("export burst limit reached: %d exports in %ds", len(self._export_times), window)
                self.ui.notify("Too many password requests", message)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, f"Too many password requests: {message}")
        self._burst_notified = False
        wait = settings["export_min_interval_seconds"] - (now - self._last_export)
        if wait > 0:
            self._sleep(wait)
        self._last_export = self._clock()

    def get_credential(self, sid: int, url: str, submit_url: Optional[str], manual: bool,
                       requester: str) -> Credential:
        card_id = self.card_id()
        entry = self._index.get(sid)
        if entry is None:
            raise AgentError(ErrorCode.NO_LOGINS_FOUND, "Unknown entry")
        page = matching.parse_url(url)
        match = matching.match_entry(url, submit_url, entry.urls)
        if page is None or match is None:
            audit.warning("refused: entry %d (%s) requested for non-matching %s", sid, entry.meta.url, url)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry does not match this site")

        approved_by_warning = False
        if not match.auto_fill:
            if not manual:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Automatic fill not allowed here")
            accepted, _ = self.ui.confirm(
                "Fill a password on a less safe page?",
                f"{requester} wants to fill the login '{entry.login}' of "
                f"{entry.site} into {matching.display_host(page.host)}.\n"
                f"Reason: {'; '.join(match.reasons)}.", warning=True)
            if not accepted:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Fill cancelled")
            approved_by_warning = True

        if not approved_by_warning:
            self._check_approval(card_id, entry, page.host, requester)

        self._rate_limit()
        try:
            with self._card_lock:
                exported = self.card.export_secret(sid)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        # Only exports that reached the card count towards the burst limit: failed attempts
        # (card locked, reset, removed) export nothing.
        self._export_times.append(self._last_export)
        self.touch()

        # The exported header is covered by the card's signature with the data: check that the
        # entry is still the one indexed (same format, login and site) and still matches the page.
        header = exported.header
        if exported.fingerprint != entry.fingerprint or header.fingerprint != entry.fingerprint:
            audit.error("refused: entry %d fingerprint %s differs from the indexed %s", sid,
                        exported.fingerprint, entry.fingerprint)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry fingerprint mismatch")
        if header.subtype != SUBTYPE_LABEL_WITH_META or header.meta != entry.meta:
            audit.error("refused: entry %d label changed since the card was unlocked", sid)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry changed on the card: lock and unlock it")
        if matching.match_entry(url, submit_url, header.meta.url.split()) is None:
            audit.error("refused: exported entry %d does not match %s", sid, url)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry does not match this site")
        try:
            password = decode_password(exported.data)
        except SecretFormatError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Unreadable entry: {exc}") from exc
        audit.info("exported entry %d (%s) for %s, requested by %s", sid, entry.meta.url, page.host, requester)
        return Credential(login=header.meta.login, password=password)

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
            f"{requester} requests the password of '{entry.login}' "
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
            if old is None or matching.match_entry(url, None, old.urls) is None:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry to update does not match this site")

        # Keep the descriptor of an updated entry; new entries have none (the site is shown instead)
        meta = LabelMeta(descriptor=old.meta.descriptor if old else "", login=login or "",
                         url=matching.compact_domain(url))
        try:
            data = encode_password(password)
            label = encode_label(meta)
        except SecretFormatError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR,
                             f"Cannot store this login on the card: {exc}. Login and website together "
                             "must fit in 124 bytes.") from exc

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
                new_sid, fingerprint = self.card.import_secret(SECRET_TYPE_PASSWORD, SUBTYPE_LABEL_WITH_META,
                                                               label, data)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        self._index[new_sid] = IndexEntry(sid=new_sid, meta=meta, fingerprint=fingerprint)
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
