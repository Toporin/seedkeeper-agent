"""Card session: lock state, the in-memory site index, and every card operation.

The site index maps secret IDs to sites. It is built at unlock from the headers of
Password secrets with subtype 0x01, whose label holds descriptor, login and url (see
secret_format.py), so no password is exported to build it. It lives only in this
process and is never sent to the extension: get-logins returns matching entries
without passwords, and get-credential re-checks the match and exports a single secret.

Derived passwords (see specification-password-derivation.md) are listed next to the card
entries: their parameters come from the encrypted store of each master password in use
(derived_index.py), and their password is derived by the card when it is filled.

Credit cards (credit_card.py) are listed from their header label (cardholder name, first and
last digits); the number, expiry date and code are exported only when a card is filled.
Identities (identity.py) likewise: label, email and names in the header, the rest in the secret.
"""

import collections
import hashlib
import hmac
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple, Union

from . import derivation, derived_store, identity, matching, nostr_sync
from .card import (CardBackend, CardError, CardFull, CardLocked, CardNotPresent, CardReset, PinBlocked,
                   WrongPin, fingerprint_of)
from .config import Config
from .constants import (EXPORT_ALLOWED, MAX_LABEL_BYTES, SECRET_TYPE_CREDIT_CARD, SECRET_TYPE_IDENTITY,
                        SECRET_TYPE_PASSWORD, ErrorCode)
from .credit_card import CREDIT_CARD_SUBTYPE, CreditCardData, CreditCardFormatError, CreditCardLabel
from .derived_index import DEDICATED_LABEL, MASTER_PASSWORD_SIZE, DerivedIndex, MasterPassword, entry_id
from .derived_store import Conflict, DerivedEntry, StoreError
from .paths import is_frozen
from .secret_format import (SUBTYPE_LABEL_WITH_META, LabelMeta, SecretFormatError, decode_password, encode_label,
                            encode_password)
from .ui import (DerivedAccounts, GeneratorRequest, StoredAccount, StoredCreditCard, StoredIdentity, SyncReport,
                 UserInterface)

logger = logging.getLogger(__name__)
audit = logging.getLogger("seedkeeper_agent.audit")

STATE_NO_CARD = "no-card"
STATE_LOCKED = "locked"
STATE_UNLOCKED = "unlocked"

EVENT_LOCKED = "database-locked"
EVENT_UNLOCKED = "database-unlocked"

UNLOCK_PROMPT_DEBOUNCE_SECONDS = 3.0
PENDING_DERIVED_LIFETIME = 30 * 60  # a generated derived password can be saved for this long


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
class CreditCardEntry:
    sid: int
    label: CreditCardLabel
    raw_label: bytes
    fingerprint: str


@dataclass
class IdentityEntry:
    sid: int
    header: identity.Identity  # label fields only
    raw_label: bytes
    fingerprint: str


@dataclass
class Credential:
    login: str
    password: str


@dataclass
class PendingDerived:
    """A derived password given to the browser by generate-password, not saved yet."""
    time: float
    fingerprint: str
    entry: DerivedEntry
    digest: bytes  # SHA-256 of the password


@dataclass
class SyncOutcome:
    """Result of the synchronization of one master password's database."""
    found: bool = False  # a readable copy was on the relays
    taken: int = 0  # entries added or replaced from it
    conflicts: List[Conflict] = field(default_factory=list)
    entries: int = 0
    up_to_date: bool = False  # the relays already had the merged database
    published: int = 0
    relays: int = 0
    error: str = ""
    naddr: str = ""  # NIP-19 address of the database on the relays (its newest version)

    def describe(self) -> str:
        parts = [f"{self.entries} account{'s' if self.entries != 1 else ''}"]
        if not self.found and not self.error:
            parts.append("no copy on the relays yet")
        if self.taken:
            parts.append(f"{self.taken} received from the relays")
        if self.up_to_date:
            parts.append("the relays are up to date")
        elif self.published:
            parts.append(f"published to {self.published} of {self.relays} relays")
        if self.error:
            parts.append(self.error)
        return "; ".join(parts).rstrip(".") + "."


def _describe_conflict(conflict: Conflict) -> str:
    def params(e: DerivedEntry) -> str:
        if e.deleted:
            return "deleted"
        return f"{derivation.describe_length(e.ptype, e.length)}, {derivation.describe_type(e.ptype)}"
    kept = conflict.kept
    other = conflict.remote if kept is conflict.local else conflict.local
    source = "this computer" if kept is conflict.local else "the relays"
    return (f"{conflict.local.domain}, login '{conflict.local.login or '(none)'}', counter {kept.counter}: "
            f"kept the version of {source} ({params(kept)}) rather than {params(other)}.")


def _derived_name(entry: DerivedEntry) -> str:
    parsed = matching.parse_url(entry.domain)
    return (matching.display_host(parsed.host) if parsed else entry.domain) + " (derived)"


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
        self._cards: Dict[int, CreditCardEntry] = {}
        self._identities: Dict[int, IdentityEntry] = {}
        self._last_activity = clock()
        self._export_times = collections.deque()
        self._last_export = -1e9
        self._burst_notified = False
        self._clients = 0
        self._no_clients_since: Optional[float] = None
        self.listeners: List[Callable[[str], None]] = []
        self.derived = DerivedIndex(config.path.parent)
        self._pending: List[PendingDerived] = []
        self._generation = 0  # increased at each lock: background syncs of an older unlock stop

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
            self._cards.clear()
            self._identities.clear()
            self.derived.clear()
            self._pending.clear()
            self._generation += 1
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
            self._cards = {}
            self._identities = {}
            ignored = 0
            for header in headers:
                if header.type == SECRET_TYPE_CREDIT_CARD and header.subtype == CREDIT_CARD_SUBTYPE:
                    try:
                        label = CreditCardLabel.decode(header.label)
                    except CreditCardFormatError as exc:
                        logger.info("credit card %d ignored: %s", header.sid, exc)
                        continue
                    self._cards[header.sid] = CreditCardEntry(header.sid, label, bytes(header.label),
                                                              header.fingerprint)
                    continue
                if header.type == SECRET_TYPE_IDENTITY and header.subtype == identity.IDENTITY_SUBTYPE:
                    try:
                        self._identities[header.sid] = IdentityEntry(header.sid, identity.decode_header(header.label),
                                                                     bytes(header.label), header.fingerprint)
                    except ValueError as exc:
                        logger.info("identity %d ignored: %s", header.sid, exc)
                    continue
                if header.type != SECRET_TYPE_PASSWORD:
                    continue
                meta = header.meta
                # Only Password secrets with subtype 0x01 and a url can be matched with sites.
                # The default subtype (login and url inside the secret) is deprecated.
                if meta is None or not meta.url.strip():
                    ignored += 1
                    continue
                self._index[header.sid] = IndexEntry(sid=header.sid, meta=meta, fingerprint=header.fingerprint)
            self.derived.set_masters(headers)
            derived_errors = self._open_derived_stores()
        self.touch()
        audit.info("unlocked: %d site entries indexed, %d derived, %d credit cards, %d identities", len(self._index),
                   self.derived.count(), len(self._cards), len(self._identities))
        if ignored:
            logger.info("%d password entries ignored: deprecated format, or no website in their label", ignored)
        self._set_state(STATE_UNLOCKED, f"{len(self._index) + self.derived.count()} logins")
        for error in derived_errors:
            self.ui.notify("Derived passwords unavailable", error)
        for fp in list(self.derived.sync_keys):
            self._start_sync(fp)

    # ------------------------------------------------------- derived passwords

    def _open_derived_stores(self) -> List[str]:
        """At unlock (card lock held): open the store of each master password that has a file
        (and of the dedicated one, to fetch it when sync is on). Failures do not prevent the
        unlock; they are returned as messages."""
        errors = []
        sync = self._sync_enabled()
        for fp in self.derived.fingerprints_in_use():
            master = self.derived.masters[fp]
            if not self.derived.has_file(fp) and not sync:
                continue  # opened when first needed
            if not master.derivable:
                errors.append(f"Master password {fp} cannot be derived: its export rights do not allow it.")
                continue
            try:
                self._open_store(fp)
                if sync:
                    self._sync_key(fp)
            except CardError as exc:
                # a removed or reset card is noticed by the next poll() or request
                logger.error("derived passwords of %s: %s", fp, exc)
                errors.append(f"Master password {fp}: {exc}")
            except AgentError as exc:
                errors.append(exc.message)
        return errors

    def _derive_raw(self, fingerprint: str, salt: bytes) -> bytes:
        """Card derivation (raises CardError). Callers hold or take the card lock."""
        master = self.derived.masters.get(fingerprint)
        if master is None:
            raise AgentError(ErrorCode.NO_LOGINS_FOUND, f"Master password {fingerprint} is not on this card")
        with self._card_lock:
            raw = self.card.derive_master_password(master.sid, salt)
        if len(raw) != derivation.DERIVED_SIZE:
            raise CardError(f"unexpected derivation size {len(raw)}")
        return raw

    def _derive(self, fingerprint: str, salt: bytes) -> bytes:
        try:
            return self._derive_raw(fingerprint, salt)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc

    def _open_store(self, fingerprint: str):
        """Store of a master password, derived and loaded on first use. Raises CardError."""
        store = self.derived.stores.get(fingerprint)
        if store is not None:
            return store
        if fingerprint in self.derived.unreadable:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"The derived passwords file of master password {fingerprint} "
                                                      f"cannot be read: {self.derived.unreadable[fingerprint]}")
        key = self._derive_raw(fingerprint, derivation.STORE_KEY_SALT)[:derived_store.KEY_LEN]
        try:
            return self.derived.open(fingerprint, key)
        except StoreError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"The derived passwords file of master password {fingerprint} "
                                                      f"cannot be read: {exc}") from exc

    def _sync_key(self, fingerprint: str) -> bytes:
        key = self.derived.sync_keys.get(fingerprint)
        if key is None:
            key = self._derive_raw(fingerprint, derivation.SYNC_KEY_SALT)[:32]
            self.derived.sync_keys[fingerprint] = key
        return key

    def _dedicated_master(self) -> MasterPassword:
        """The master password used for new derived passwords, created on the card if missing."""
        master = self.derived.dedicated()
        if master is not None:
            if not master.derivable:
                raise AgentError(ErrorCode.UNKNOWN_ERROR,
                                 f"The master password '{DEDICATED_LABEL}' on the card does not allow derivation "
                                 "(its export rights must allow plain export).")
            return master
        try:
            with self._card_lock:
                sid, fingerprint = self.card.generate_master_password(DEDICATED_LABEL, os.urandom(64),
                                                                      MASTER_PASSWORD_SIZE, EXPORT_ALLOWED)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        master = MasterPassword(sid, fingerprint, DEDICATED_LABEL, EXPORT_ALLOWED)
        self.derived.add_master(master)
        audit.info("created master password %s (sid %d)", fingerprint, sid)
        self.ui.notify("Master password created",
                       f"A master password ({fingerprint}) was created on the card for derived passwords.")
        return master

    def _derived_password(self, fingerprint: str, entry: DerivedEntry) -> str:
        """Rate-limited like an export."""
        self._rate_limit()
        raw = self._derive(fingerprint, derivation.build_salt(entry.domain, entry.login, entry.counter))
        self._export_times.append(self._last_export)
        self.touch()
        return derivation.render(raw, entry.ptype, entry.length)

    def generate_password(self, url: Optional[str], login: str, requester: str) -> Optional[str]:
        """generate-password from a site: ask the user for a random or a derived password.
        Returns the password, or None for a random one to be generated by the caller."""
        if not url or not self.unlocked:
            return None
        page = matching.parse_url(url)
        if page is None or page.scheme not in ("http", "https"):
            return None
        self.card_id()
        domain = matching.compact_domain(url)
        dedicated = self.derived.dedicated()
        store = None
        if dedicated is not None and dedicated.derivable:
            try:
                store = self._open_store(dedicated.fingerprint)
            except CardError as exc:
                raise self._handle_card_failure(exc) from exc
        record = store.record(domain, login) if store is not None else None  # deleted or not
        existing = record if record is not None and not record.deleted else None
        request = GeneratorRequest(
            requester=requester, domain=domain, login=login,
            counter=record.counter + 1 if record else 0,  # every change raises the counter
            ptype=existing.ptype if existing else derivation.DEFAULT_TYPE,
            length=existing.length if existing else derivation.DEFAULT_PASSWORD_LENGTH,
            existing=existing is not None, master_exists=dedicated is not None,
            random_length=max(derivation.MIN_PASSWORD_LENGTH, min(derivation.MAX_PASSWORD_LENGTH, int(
                self.config.settings["password_generator_length"]))))
        choice = self.ui.ask_generator(request)
        if choice is None:
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Password generation cancelled")
        if not choice.derived:
            if not choice.password:
                return None  # the caller makes one
            try:
                encode_password(choice.password)
            except SecretFormatError as exc:
                raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Invalid password: {exc}") from exc
            audit.info("random password chosen in the generator for %s, requested by %s", domain, requester)
            return choice.password
        entry = DerivedEntry(domain, choice.login, choice.counter, choice.ptype, choice.length)
        try:
            entry.validate()
        except ValueError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Invalid derivation parameters: {exc}") from exc

        master = self._dedicated_master()
        try:
            store = self._open_store(master.fingerprint)  # fail now rather than when saving
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        record = store.record(domain, entry.login)
        if record is not None and entry.counter <= record.counter and entry != record:
            # A lower or equal counter would lose the merge with the other devices' copies
            message = (f"Counter {record.counter} was already used for '{entry.login}' on {domain}: "
                       f"choose a counter above {record.counter}.")
            self.ui.notify("Derived password not generated", message)
            raise AgentError(ErrorCode.UNKNOWN_ERROR, message)
        password = self._derived_password(master.fingerprint, entry)
        now = self._clock()
        self._pending = [p for p in self._pending if now - p.time < PENDING_DERIVED_LIFETIME
                         and (p.entry.domain, p.entry.login) != (domain, entry.login)]
        self._pending.append(PendingDerived(now, master.fingerprint, entry,
                                            hashlib.sha256(password.encode("utf-8")).digest()))
        audit.info("derived password generated for %s (master %s, counter %d), requested by %s", domain,
                   master.fingerprint, entry.counter, requester)
        return password

    def list_stored_accounts(self) -> List[StoredAccount]:
        """Password secrets with subtype 0x01 on the card, from a fresh list of the secret headers
        (so entries added by another program are listed too); no password is exported. Raises
        AgentError if the card is locked."""
        headers = self._fresh_headers()
        accounts = [StoredAccount(h.meta.url, h.meta.login, h.fingerprint)
                    for h in headers if h.type == SECRET_TYPE_PASSWORD and h.meta is not None]
        self.touch()
        return sorted(accounts, key=lambda a: (a.domain, a.login, a.fingerprint))

    def _fresh_headers(self) -> list:
        """A fresh list of the secret headers (entries added by another program since unlock are
        included); nothing is exported. Raises AgentError if the card is locked."""
        self.card_id()
        try:
            with self._card_lock:
                return self.card.list_headers()
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc

    def list_stored_credit_cards(self) -> List[StoredCreditCard]:
        """Credit card secrets on the card, from a fresh list of the secret headers; nothing is
        exported. Labels that cannot be decoded are skipped. Raises AgentError if the card is locked."""
        cards = []
        for h in self._fresh_headers():
            if h.type != SECRET_TYPE_CREDIT_CARD or h.subtype != CREDIT_CARD_SUBTYPE:
                continue
            try:
                label = CreditCardLabel.decode(h.label)
            except CreditCardFormatError as exc:
                logger.info("credit card %d not listed: %s", h.sid, exc)
                continue
            cards.append(StoredCreditCard(label.name, label.masked_number(), label.descriptor))
        self.touch()
        return sorted(cards, key=lambda c: (c.name.lower(), c.number, c.descriptor))

    def list_stored_identities(self) -> List[StoredIdentity]:
        """Identity secrets on the card, from a fresh list of the secret headers; nothing is
        exported. Labels that cannot be decoded are skipped. Raises AgentError if the card is locked."""
        identities = []
        for h in self._fresh_headers():
            if h.type != SECRET_TYPE_IDENTITY or h.subtype != identity.IDENTITY_SUBTYPE:
                continue
            try:
                header = identity.decode_header(h.label)
            except ValueError as exc:
                logger.info("identity %d not listed: %s", h.sid, exc)
                continue
            identities.append(StoredIdentity(header.label, identity.autocomplete(header)["name"], header.email))
        self.touch()
        return sorted(identities, key=lambda i: (i.label.lower(), i.name.lower(), i.email.lower()))

    def show_stored_credit_cards(self) -> None:
        """Tray menu: show the credit cards stored on the card, or why they cannot be listed."""
        try:
            cards = self.list_stored_credit_cards()
        except AgentError as exc:
            message = "Unlock the card first." if exc.code == ErrorCode.DATABASE_NOT_OPENED else exc.message
            self.ui.notify("Stored credit cards", message)
            return
        audit.info("stored credit cards listed from the tray (%d)", len(cards))
        self.ui.show_stored_credit_cards(cards)

    def show_stored_identities(self) -> None:
        """Tray menu: show the identities stored on the card, or why they cannot be listed."""
        try:
            identities = self.list_stored_identities()
        except AgentError as exc:
            message = "Unlock the card first." if exc.code == ErrorCode.DATABASE_NOT_OPENED else exc.message
            self.ui.notify("Stored identities", message)
            return
        audit.info("stored identities listed from the tray (%d)", len(identities))
        self.ui.show_stored_identities(identities)

    def applet_version(self):
        """Version of the inserted card's Seedkeeper applet (About window), or None."""
        try:
            with self._card_lock:
                return self.card.applet_version()
        except CardError:
            return None

    def show_stored_accounts(self) -> None:
        """Tray menu: show the logins stored on the card, or why they cannot be listed."""
        try:
            accounts = self.list_stored_accounts()
        except AgentError as exc:
            message = "Unlock the card first." if exc.code == ErrorCode.DATABASE_NOT_OPENED else exc.message
            self.ui.notify("Stored password accounts", message)
            return
        audit.info("stored password accounts listed from the tray (%d)", len(accounts))
        try:
            with self._card_lock:
                memory = self.card.memory_status()
        except CardError as exc:  # the list is still worth showing
            logger.warning("cannot read the card's memory status: %s", exc)
            memory = None
        self.ui.show_stored_accounts(accounts, memory)

    def list_derived_accounts(self) -> List[DerivedAccounts]:
        """Derived passwords saved for each master password on the card that has some (from the
        open store, or its encrypted file). Raises AgentError if the card is locked."""
        self.card_id()
        groups = []
        for fp in self.derived.fingerprints_in_use():
            master = self.derived.masters[fp]
            group = DerivedAccounts(fp, master.label, [])
            if fp not in self.derived.stores and not self.derived.has_file(fp):
                groups.append(group)  # dedicated master password with nothing saved yet
                continue
            try:
                if not master.derivable:
                    raise AgentError(ErrorCode.UNKNOWN_ERROR, "Its export rights do not allow derivation.")
                store = self._open_store(fp)
                with self.derived.lock:
                    group.entries = sorted(store.entries(), key=lambda e: (e.domain, e.login))
            except CardError as exc:
                raise self._handle_card_failure(exc) from exc
            except AgentError as exc:
                group.error = exc.message
            groups.append(group)
        self.touch()
        return groups

    def show_derived_accounts(self) -> None:
        """Tray menu: show the derived password accounts, or why they cannot be listed."""
        try:
            groups = self.list_derived_accounts()
        except AgentError as exc:
            message = "Unlock the card first." if exc.code == ErrorCode.DATABASE_NOT_OPENED else exc.message
            self.ui.notify("Derived password accounts", message)
            return
        audit.info("derived password accounts listed from the tray (%d)", sum(len(g.entries) for g in groups))
        self.ui.show_derived_accounts(groups)

    def _find_pending(self, domain: str, login: str, password: str) -> Optional[PendingDerived]:
        now = self._clock()
        self._pending = [p for p in self._pending if now - p.time < PENDING_DERIVED_LIFETIME]
        digest = hashlib.sha256(password.encode("utf-8")).digest()
        for p in self._pending:
            if p.entry.domain == domain and p.entry.login == login and hmac.compare_digest(p.digest, digest):
                return p
        return None

    def _derived_changed(self, fingerprint: str) -> None:
        """Save the store (done by the index) and share it when sync is on."""
        if self._sync_enabled():
            try:
                self._sync_key(fingerprint)
            except CardError as exc:
                logger.warning("no sync key for %s: %s", fingerprint, exc)
                return
            self._start_sync(fingerprint)

    # -------------------------------------------------------------------- sync

    def _sync_enabled(self) -> bool:
        if not self.config.settings["nostr_sync"]:
            return False
        if not nostr_sync.available():
            logger.warning("nostr_sync is on but coincurve or websockets cannot be loaded: %s",
                           nostr_sync.unavailable_reason())
            return False
        return True

    def _start_sync(self, fingerprint: str) -> None:
        store_key = self.derived.store_keys.get(fingerprint)
        sync_key = self.derived.sync_keys.get(fingerprint)
        if not store_key or not sync_key:
            return
        threading.Thread(target=self.sync_store, args=(fingerprint, store_key, sync_key, self._generation),
                         name=f"sync-{fingerprint}", daemon=True).start()

    def sync_store(self, fingerprint: str, store_key: bytes, sync_key: bytes, generation: int) -> None:
        """Automatic sync (setting nostr_sync), in a background thread: the outcome is logged."""
        outcome = self._sync_one(fingerprint, store_key, sync_key, generation)
        for conflict in outcome.conflicts:
            logger.warning("sync of %s: %s/%s changed on two devices with counter %d; kept %s", fingerprint,
                           conflict.local.domain, conflict.local.login, conflict.local.counter,
                           conflict.kept.to_list())
        if outcome.error:
            logger.error("sync of %s: %s", fingerprint, outcome.error)

    def _sync_one(self, fingerprint: str, store_key: bytes, sync_key: bytes, generation: int,
                  progress: Callable[[str], None] = lambda text: None) -> "SyncOutcome":
        """Fetch the newest copy from the relays, merge it, save, and publish the result if the
        relays do not have it yet. Network and store errors end up in the outcome."""
        outcome = SyncOutcome()
        relays = list(self.config.settings["nostr_relays"])
        progress(f"Fetching the database from {len(relays)} Nostr relays...")
        try:
            remote = nostr_sync.get(sync_key, relays)
        except Exception as exc:
            logger.exception("sync of %s: fetch failed", fingerprint)
            outcome.error = f"Cannot fetch from the relays: {exc}"
            return outcome
        remote_store, remote_time = None, 0
        if remote is not None:
            blob, remote_time = remote.blob, remote.created_at
            self._log_event(fingerprint, "fetched", remote.event_id, remote.pubkey, remote.relays)
            outcome.naddr = nostr_sync.naddr(remote.pubkey, remote.relays)
            try:
                remote_store = derived_store.unseal(fingerprint, store_key, blob)
            except StoreError as exc:
                # e.g. written by a newer version: never overwrite it
                outcome.error = f"The copy on the relays cannot be read ({exc}); it was left unchanged."
                return outcome
        outcome.found = remote_store is not None
        with self.derived.lock:
            if generation != self._generation:
                outcome.error = "The card was locked during the synchronization."
                return outcome
            local = self.derived.stores.get(fingerprint)
            if local is None or fingerprint in self.derived.unreadable:
                outcome.error = "The local database cannot be read."
                return outcome
            if remote_store is not None:
                progress("Merging with the local database...")
                merge = local.merge(remote_store)
                outcome.taken, outcome.conflicts = merge.taken, merge.conflicts
                if merge.changed:
                    try:
                        self.derived.save(fingerprint)
                    except (OSError, StoreError) as exc:
                        outcome.error = f"Cannot save the merged database: {exc}"
                        return outcome
                    audit.info("sync of %s: merged %d entries from the relays", fingerprint, merge.taken)
            outcome.entries = len(local)
            if remote_store == local:
                outcome.up_to_date = True
                return outcome
            blob = derived_store.seal(local, store_key)
        if len(blob) > nostr_sync.MAX_SYNC_BLOB:
            outcome.error = (f"The database is too large to publish ({len(blob)} bytes, "
                             f"at most {nostr_sync.MAX_SYNC_BLOB}).")
            return outcome
        progress(f"Publishing the database to {len(relays)} Nostr relays...")
        try:
            published = nostr_sync.put(sync_key, blob, relays, created_at=max(int(time.time()), remote_time + 1))
        except Exception as exc:
            logger.exception("sync of %s: publish failed", fingerprint)
            outcome.error = f"Cannot publish to the relays: {exc}"
            return outcome
        outcome.published, outcome.relays = len(published.accepted), len(relays)
        if published.accepted:
            logger.info("sync of %s: published to %d of %d relays", fingerprint, len(published.accepted), len(relays))
            self._log_event(fingerprint, "published", published.event_id, published.pubkey, published.accepted)
            outcome.naddr = nostr_sync.naddr(published.pubkey, published.accepted)
        else:
            outcome.error = "No relay accepted the update."
        return outcome

    @staticmethod
    def _log_event(fingerprint: str, what: str, event_id: str, pubkey: str, relays: List[str]) -> None:
        """Identifiers to find the event with any Nostr tool (e.g. `nak fetch <nevent>`)."""
        logger.info("sync of %s: %s event %s (nevent %s, naddr %s)", fingerprint, what, event_id,
                    nostr_sync.nevent(event_id, relays, pubkey), nostr_sync.naddr(pubkey, relays))

    def show_sync(self) -> None:
        """Tray menu "Sync login databases...": the sync window runs sync_now() if the user
        confirms."""
        self.ui.show_sync(list(self.config.settings["nostr_relays"]), self.sync_now)

    def sync_now(self, progress: Callable[[str], None]) -> SyncReport:
        """Synchronize, through the Nostr relays, the database of each master password on the
        card that is in use. Called from the sync window, in a worker thread."""
        try:
            return self._sync_now(progress)
        except AgentError as exc:
            return SyncReport(error=exc.message)
        except Exception as exc:  # shown in the window rather than lost in a thread
            logger.exception("sync failed")
            return SyncReport(error=f"Synchronization failed: {exc}")

    def _sync_now(self, progress: Callable[[str], None]) -> SyncReport:
        if not nostr_sync.available():
            reason = nostr_sync.unavailable_reason()
            logger.warning("sync unavailable: %s", reason)
            if is_frozen():  # a packaged agent: the build is missing a module, nothing for the user to install
                message = "Synchronization is not available in this build of the agent"
            else:
                message = ("Synchronization needs the optional packages coincurve and websockets: "
                           "pip install 'seedkeeper-agent[sync]'")
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"{message}{f' ({reason})' if reason else ''}.")
        if self.state == STATE_NO_CARD:
            raise AgentError(ErrorCode.DATABASE_NOT_OPENED, "No Seedkeeper card found. Insert your card in the "
                                                            "reader, unlock it, then click Sync again.")
        if not self.unlocked:
            self.request_unlock("Sync login databases", force=True)
            raise AgentError(ErrorCode.DATABASE_NOT_OPENED, "The Seedkeeper card is locked. Enter its PIN in the "
                                                            "window that opened, then click Sync again.")
        generation = self._generation
        fingerprints = self.derived.fingerprints_in_use()
        if not fingerprints:
            raise AgentError(ErrorCode.NO_LOGINS_FOUND, "There is no master password on the card yet. It is "
                                                        "created the first time you choose a derived password "
                                                        "in the password generator.")
        report = SyncReport()
        for fp in fingerprints:
            master = self.derived.masters[fp]
            name = f"Master password {fp}"
            if not master.derivable:
                report.lines.append(f"{name}: skipped, its export rights do not allow derivation.")
                continue
            progress(f"{name}: deriving the keys on the card...")
            try:
                self._open_store(fp)
                sync_key = self._sync_key(fp)
            except CardError as exc:
                raise self._handle_card_failure(exc) from exc
            except AgentError as exc:
                report.lines.append(f"{name}: {exc.message}")
                continue
            self.touch()
            outcome = self._sync_one(fp, self.derived.store_keys[fp], sync_key, generation,
                                     lambda text: progress(f"{name}: {text}"))
            report.lines.append(f"{name}: {outcome.describe()}")
            if outcome.naddr:
                report.addresses.append((fp, outcome.naddr, nostr_sync.VIEWER_URL + outcome.naddr))
            for conflict in outcome.conflicts:
                report.conflicts.append(_describe_conflict(conflict))
            audit.info("sync of %s from the tray: %s", fp, outcome.describe())
        return report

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
        for eid, _, entry, match in self.derived.find(url, submit_url):
            results.append({
                "sid": eid,
                "login": entry.login,
                "name": _derived_name(entry),
                "rank": match.rank,
                "autoFill": match.auto_fill,
                "warnings": match.reasons,
            })
        results.sort(key=lambda r: (-r["rank"], r["login"]))
        return results

    def check_password(self, url: str, submit_url: Optional[str], login: str, password: str,
                       requester: str) -> bool:
        """check-password: whether `password` is the one saved for `login` on this page (any
        login if empty), so the browser does not offer to save it again. Nothing is exported:
        a card entry is compared through its fingerprint (the first 4 bytes of SHA-256 of the
        secret data, in the index since unlock); a derived entry is derived and compared here.
        The answer only concerns entries matching the page, whose site gets these passwords at
        login anyway."""
        self.card_id()
        if not password:
            return False
        login = (login or "").strip()
        try:
            fingerprint = fingerprint_of(encode_password(password))
        except SecretFormatError:
            return False  # too long to be stored on the card
        known = any(entry.fingerprint == fingerprint
                    for entry in list(self._index.values())
                    if (not login or entry.login == login) and matching.match_entry(url, submit_url, entry.urls))
        if not known:
            digest = hashlib.sha256(password.encode("utf-8")).digest()
            for _, fp, entry, _ in self.derived.find(url, submit_url):
                if login and entry.login != login:
                    continue
                self._rate_limit()  # paces card derivations like exports, without counting as one
                raw = self._derive(fp, derivation.build_salt(entry.domain, entry.login, entry.counter))
                rendered = derivation.render(raw, entry.ptype, entry.length)
                if hmac.compare_digest(hashlib.sha256(rendered.encode("utf-8")).digest(), digest):
                    known = True
                    break
        self.touch()
        page = matching.parse_url(url)
        audit.info("password check on %s, requested by %s: %s", page.host if page else "?", requester,
                   "saved" if known else "not saved")
        return known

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

    def _authorize_fill(self, card_id: str, approval_key: str, login: str, site: str, urls: List[str],
                        url: str, submit_url: Optional[str], manual: bool, requester: str) -> matching.ParsedUrl:
        """Match, warning for manual-only matches, and approval. Returns the parsed page."""
        page = matching.parse_url(url)
        match = matching.match_entry(url, submit_url, urls)
        if page is None or match is None:
            audit.warning("refused: entry %s (%s) requested for non-matching %s", approval_key, " ".join(urls), url)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry does not match this site")

        if not match.auto_fill:
            if not manual:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Automatic fill not allowed here")
            accepted, _ = self.ui.confirm(
                "Fill a password on a less safe page?",
                f"{requester} wants to fill the login '{login}' of "
                f"{site} into {matching.display_host(page.host)}.\n"
                f"Reason: {'; '.join(match.reasons)}.", warning=True)
            if not accepted:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Fill cancelled")
        else:
            self._check_approval(card_id, approval_key, f"the password of '{login}'", page.host, requester)
        return page

    def get_credential(self, sid: Union[int, str], url: str, submit_url: Optional[str], manual: bool,
                       requester: str) -> Credential:
        if isinstance(sid, str):
            return self._get_derived_credential(sid, url, submit_url, manual, requester)
        card_id = self.card_id()
        entry = self._index.get(sid)
        if entry is None:
            raise AgentError(ErrorCode.NO_LOGINS_FOUND, "Unknown entry")
        page = self._authorize_fill(card_id, entry.fingerprint, entry.login, entry.site, entry.urls, url,
                                    submit_url, manual, requester)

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

    def _get_derived_credential(self, eid: str, url: str, submit_url: Optional[str], manual: bool,
                                requester: str) -> Credential:
        card_id = self.card_id()
        found = self.derived.lookup(eid)
        if found is None:
            raise AgentError(ErrorCode.NO_LOGINS_FOUND, "Unknown entry")
        fingerprint, entry = found
        page = self._authorize_fill(card_id, eid, entry.login, _derived_name(entry), [entry.domain], url,
                                    submit_url, manual, requester)
        password = self._derived_password(fingerprint, entry)
        audit.info("derived entry %s (%s) for %s, requested by %s", eid, entry.domain, page.host, requester)
        return Credential(login=entry.login, password=password)

    def _check_approval(self, card_id: str, approval_key: str, what: str, page_host: str, requester: str,
                        title: str = "Allow password fill?", site: Optional[str] = None) -> None:
        """approval_key: the secret fingerprint of a card entry, or the id of a derived entry.
        what: what is requested ("the password of 'alice'"); site: page_host for display."""
        mode = self.config.settings["approval_mode"]
        if mode == "never":
            return
        if mode == "first":
            decision = self.config.get_approval(card_id, approval_key, page_host)
            if decision == "allow":
                return
            if decision == "deny":
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Denied for this site")
        accepted, remember = self.ui.confirm(
            title, f"{requester} requests {what} for {site or matching.display_host(page_host)}.",
            remember_option=(mode == "first"))
        if mode == "first" and remember:
            self.config.set_approval(card_id, approval_key, page_host, "allow" if accepted else "deny")
        if not accepted:
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Fill denied")

    # ------------------------------------------------------------ credit cards

    def list_credit_cards(self) -> List[CreditCardEntry]:
        """Credit cards indexed at unlock, from their labels: nothing is exported."""
        self.card_id()
        self.touch()
        return sorted(self._cards.values(), key=lambda c: c.label.title())

    def get_credit_card(self, sid: int, url: str, frame_url: Optional[str],
                        requester: str) -> Tuple[CreditCardLabel, CreditCardData]:
        """Exports one credit card, to be filled into the page `url` (the browser tab), or into a
        frame of it at `frame_url` (see _export_for_fill)."""
        entry = self._cards.get(sid)
        if entry is None:
            self.card_id()
            raise AgentError(ErrorCode.NO_LOGINS_FOUND, "Unknown credit card")
        data = self._export_for_fill(entry, SECRET_TYPE_CREDIT_CARD, f"the credit card {entry.label.title()}",
                                     "credit card", url, frame_url, requester)
        try:
            return entry.label, CreditCardData.decode(data)
        except CreditCardFormatError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Unreadable credit card: {exc}") from exc

    def list_identities(self) -> List[IdentityEntry]:
        """Identities indexed at unlock, from their labels: nothing is exported."""
        self.card_id()
        self.touch()
        return sorted(self._identities.values(), key=lambda i: identity.title(i.header).lower())

    def get_identity(self, sid: int, url: str, frame_url: Optional[str], requester: str) -> identity.Identity:
        """Exports one identity, for a form asking more than its label has (see _export_for_fill)."""
        entry = self._identities.get(sid)
        if entry is None:
            self.card_id()
            raise AgentError(ErrorCode.NO_LOGINS_FOUND, "Unknown identity")
        data = self._export_for_fill(entry, SECRET_TYPE_IDENTITY, f"the identity '{identity.title(entry.header)}'",
                                     "identity", url, frame_url, requester)
        try:
            return identity.decode(entry.raw_label, data)
        except ValueError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Unreadable identity: {exc}") from exc

    def _export_for_fill(self, entry, secret_type: int, what: str, kind: str, url: str, frame_url: Optional[str],
                         requester: str) -> bytes:
        """Secret data of a credit card or identity `entry` (sid, raw_label, fingerprint), to be filled into the
        page `url` (the browser tab), or into a frame of it at `frame_url`. Asked like a password fill
        (approval_mode), always with a warning on a page that is not HTTPS; counted as an export."""
        card_id = self.card_id()
        page = matching.parse_url(url)
        frame = matching.parse_url(frame_url) if frame_url else None
        if any(p is None or p.scheme not in ("http", "https") for p in ([page, frame] if frame_url else [page])):
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, f"A {kind} is only filled into web pages")
        host, site = page.host, matching.display_host(page.host)
        if frame is not None and frame.host != page.host:
            # e.g. the payment provider's frame in a shop's page: both are named, and approved together
            host = f"{frame.host} in {page.host}"
            site = f"{matching.display_host(frame.host)}, in a frame of {site}"
        if any(p.scheme != "https" for p in (page, frame) if p is not None):
            accepted, _ = self.ui.confirm(
                f"Fill a {kind} on an unencrypted page?",
                f"{requester} requests {what} for {site}.\nThis page is not served over HTTPS: others on "
                "the network could read what is filled.", warning=True)
            if not accepted:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Fill cancelled")
        else:
            self._check_approval(card_id, entry.fingerprint, what, host, requester,
                                 title=f"Allow {kind} fill?", site=site)

        self._rate_limit()
        try:
            with self._card_lock:
                exported = self.card.export_secret(entry.sid)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        self._export_times.append(self._last_export)
        self.touch()

        # The exported header is covered by the card's signature with the data
        header = exported.header
        if (exported.fingerprint != entry.fingerprint or header.fingerprint != entry.fingerprint
                or header.type != secret_type or bytes(header.label) != entry.raw_label):
            audit.error("refused: %s %d changed since the card was unlocked", kind, entry.sid)
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED,
                             f"The {kind} changed on the card: lock and unlock it")
        audit.info("exported %s %d for %s, requested by %s", kind, entry.sid, host, requester)
        return exported.data

    def save_credit_card(self, url: str, name: str, data: CreditCardData, requester: str) -> CreditCardEntry:
        """set-credit-card: stores a card submitted in a page of `url`, after the user confirms. The label gets the
        cardholder name (shortened to fit) and the first and last 4 digits; the descriptor is left empty."""
        card_id = self.card_id()
        page = matching.parse_url(url)
        if page is None or page.scheme not in ("http", "https"):
            raise AgentError(ErrorCode.NO_URL_PROVIDED, "Invalid URL")
        exp_ok = not data.exp or (len(data.exp) == 4 and data.exp.isdigit() and 1 <= int(data.exp[:2]) <= 12)
        csc_ok = not data.csc or (3 <= len(data.csc) <= 4 and data.csc.isdigit())
        if not (12 <= len(data.number) <= 19 and data.number.isdigit()) or not exp_ok or not csc_ok:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, "Invalid credit card number, expiry date or security code")
        name = (name or " ".join(n for n in (data.given_name, data.additional_name, data.family_name) if n)).strip()
        # 8 bytes for the sizes and the digits: the name gets the rest, cut on a character boundary
        name = name.encode("utf-8")[:MAX_LABEL_BYTES - 8].decode("utf-8", "ignore")
        label = CreditCardLabel(name=name, first_digits=data.number[:4], last_digits=data.number[-4:])
        try:
            secret = data.encode()
            raw_label = label.encode()
        except CreditCardFormatError as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Cannot store this credit card: {exc}") from exc

        expiry = f", expiring {data.exp[:2]}/{data.exp[2:]}" if data.exp else ""
        accepted, _ = self.ui.confirm("Save credit card?", f"{requester} wants to save the credit card "
                                      f"{label.title()}{expiry} from {matching.display_host(page.host)}.")
        if not accepted:
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Save cancelled")
        try:
            with self._card_lock:
                sid, fingerprint = self.card.import_secret(SECRET_TYPE_CREDIT_CARD, CREDIT_CARD_SUBTYPE, raw_label,
                                                           secret)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        entry = CreditCardEntry(sid, label, raw_label, fingerprint)
        self._cards[sid] = entry
        self.config.set_approval(card_id, fingerprint, page.host, "allow")  # the user just confirmed it here
        self.touch()
        audit.info("saved credit card %d from %s, requested by %s", sid, page.host, requester)
        return entry

    # ------------------------------------------------------------------ save

    def save_login(self, url: str, login: str, password: str, sid: Optional[Union[int, str]],
                   requester: str) -> str:
        """set-login. A password generated as a derived password (generate_password) may be
        kept as a derived entry or stored on the card, as the user chooses. Updating an entry
        replaces it, whichever way the old and the new one are stored."""
        card_id = self.card_id()
        page = matching.parse_url(url)
        if page is None or page.scheme not in ("http", "https"):
            raise AgentError(ErrorCode.NO_URL_PROVIDED, "Invalid URL")
        if not password:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, "Empty password")
        login = login or ""

        old = None
        old_derived = None  # (fingerprint, entry)
        if isinstance(sid, str):
            old_derived = self.derived.lookup(sid)
            if old_derived is None or matching.match_entry(url, None, [old_derived[1].domain]) is None:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry to update does not match this site")
        elif sid is not None:
            old = self._index.get(sid)
            if old is None or matching.match_entry(url, None, old.urls) is None:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Entry to update does not match this site")
        old_login = old.login if old is not None else old_derived[1].login if old_derived is not None else None
        if old_login is not None and old_login != login:
            # An update only changes the password: another login is another account, saved as a
            # new entry, and the existing one is kept.
            logger.info("set-login names an entry with another login: saved as a new entry")
            old = old_derived = None

        domain = matching.compact_domain(url)
        site = matching.display_host(page.host)
        updating = old is not None or old_derived is not None
        if updating:
            title, text = "Update password?", f"{requester} wants to update the password of '{login}' on {site}."
        else:
            title, text = "Save new login?", f"{requester} wants to save the login '{login}' for {site}."

        def card_payload():
            # Keep the descriptor of an updated entry; new entries have none (the site is shown instead)
            meta = LabelMeta(descriptor=old.meta.descriptor if old else "", login=login, url=domain)
            try:
                return meta, encode_password(password), encode_label(meta)
            except SecretFormatError as exc:
                raise AgentError(ErrorCode.UNKNOWN_ERROR,
                                 f"Cannot store this login on the card: {exc}. Login and website together "
                                 "must fit in 124 bytes.") from exc

        pending = self._find_pending(domain, login, password)
        if pending is None:
            payload = card_payload()  # refuse before asking the user
            accepted, _ = self.ui.confirm(title, text)
            if not accepted:
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Save cancelled")
        else:
            choice = self.ui.choose(title, text + "\nThis password was derived from the master password on the "
                                    "card. Keep it as:", [
                                        "Derived password: only its parameters are kept, in an encrypted "
                                        "file (no space used on the card)",
                                        "Standard password: stored on the card with its login and site"])
            if choice not in (0, 1):
                raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Save cancelled")
            if choice == 0:
                return self._save_derived(card_id, page, pending, old, old_derived, site, updating)
            payload = card_payload()

        meta, data, label = payload
        try:
            with self._card_lock:
                new_sid, fingerprint = self.card.import_secret(SECRET_TYPE_PASSWORD, SUBTYPE_LABEL_WITH_META,
                                                               label, data)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        self._index[new_sid] = IndexEntry(sid=new_sid, meta=meta, fingerprint=fingerprint)
        # the user just confirmed this login for this site
        self.config.set_approval(card_id, fingerprint, page.host, "allow")
        if pending is not None:
            self._pending.remove(pending)
        self.touch()

        if old_derived is not None:
            self._remove_derived(*old_derived)
        if old is not None:
            self._delete_replaced(old, login, site)
        if not updating:
            audit.info("saved entry %d for %s", new_sid, page.host)
            return "created"
        audit.info("updated entry %s -> %d for %s", sid, new_sid, page.host)
        return "updated"

    def _save_derived(self, card_id: str, page: matching.ParsedUrl, pending: PendingDerived,
                      old: Optional[IndexEntry], old_derived, site: str, updating: bool) -> str:
        fp, entry = pending.fingerprint, pending.entry
        try:
            self._open_store(fp)
        except CardError as exc:
            raise self._handle_card_failure(exc) from exc
        try:
            self.derived.put(fp, entry)
        except (OSError, StoreError) as exc:
            raise AgentError(ErrorCode.UNKNOWN_ERROR, f"Cannot save the derived password: {exc}") from exc
        self._pending.remove(pending)
        new_id = entry_id(fp, entry.domain, entry.login)
        self.config.set_approval(card_id, new_id, page.host, "allow")
        self.touch()
        self._derived_changed(fp)
        if old_derived is not None and entry_id(old_derived[0], old_derived[1].domain, old_derived[1].login) != new_id:
            self._remove_derived(*old_derived)
        if old is not None:
            self._delete_replaced(old, entry.login, site)
        audit.info("%s derived entry %s for %s (master %s, counter %d)", "updated" if updating else "saved",
                   new_id, page.host, fp, entry.counter)
        return "updated" if updating else "created"

    def _remove_derived(self, fingerprint: str, entry: DerivedEntry) -> None:
        try:
            self.derived.remove(fingerprint, entry.domain, entry.login)
        except (OSError, StoreError) as exc:
            logger.error("removal of derived entry %s/%s failed: %s", entry.domain, entry.login, exc)
            return
        self._derived_changed(fingerprint)

    def _delete_replaced(self, old: IndexEntry, login: str, site: str) -> None:
        """Update = import, then delete the old secret (the applet cannot edit in place)."""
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
