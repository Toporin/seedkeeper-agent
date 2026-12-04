"""Card access. The agent only talks to the card through CardBackend.

PysatochipCard drives a real Seedkeeper (applet v0.2) through pysatochip, which
handles PC/SC and the mandatory secure channel. MockCard is an in-memory card
for tests and for developing the extension without hardware.
"""

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .constants import EXPORT_ALLOWED, EXPORT_MASK, SECRET_TYPE_MASTER_PASSWORD
from .secret_format import LabelMeta, SecretFormatError, decode_label, is_password_with_meta

logger = logging.getLogger(__name__)


class CardError(Exception):
    """Generic card failure."""


class CardNotPresent(CardError):
    pass


class CardLocked(CardError):
    """PIN required (e.g. another program selected the applet and reset the session)."""


class CardReset(CardLocked):
    """Another program reset the card (PC/SC 'card was reset'), e.g. Satochip-Utils opening
    it. The backend has reconnected and selected the applet again, but the PIN must be
    verified again."""


class WrongPin(CardError):
    def __init__(self, tries_left: int):
        super().__init__(f"Wrong PIN, {tries_left} tries left")
        self.tries_left = tries_left


class PinBlocked(CardError):
    pass


class CardFull(CardError):
    pass


@dataclass
class SecretHeader:
    sid: int
    type: int
    subtype: int
    label: bytes  # raw label bytes, as stored on the card
    fingerprint: str  # 8 hex chars
    export_rights: int

    @property
    def meta(self) -> Optional[LabelMeta]:
        """Descriptor, login and url of a Password secret with subtype 0x01; None for any other
        secret, or if its label is malformed."""
        if not is_password_with_meta(self.type, self.subtype):
            return None
        try:
            return decode_label(self.label)
        except SecretFormatError:
            return None


@dataclass
class ExportedSecret:
    data: bytes
    fingerprint: str  # computed from the data and checked against the header
    header: SecretHeader  # as returned with the export, covered by the card's signature


class CardBackend:
    """Interface. All methods may block; the caller serialises access."""

    def is_present(self) -> bool:
        raise NotImplementedError

    def pin_tries_left(self) -> Optional[int]:
        raise NotImplementedError

    def verify_pin(self, pin: str) -> None:
        raise NotImplementedError

    def logout(self) -> None:
        raise NotImplementedError

    def card_id(self) -> str:
        """SHA-256 of the card's authentikey, hex. Used as the 'database hash'."""
        raise NotImplementedError

    def list_headers(self) -> List[SecretHeader]:
        raise NotImplementedError

    def export_secret(self, sid: int) -> ExportedSecret:
        """Plain export of one secret, with its header."""
        raise NotImplementedError

    def import_secret(self, secret_type: int, subtype: int, label: bytes, data: bytes) -> Tuple[int, str]:
        """Plain import, exportable in plaintext. Returns (sid, fingerprint)."""
        raise NotImplementedError

    def delete_secret(self, sid: int) -> bool:
        raise NotImplementedError

    def generate_master_password(self, label: str, entropy: bytes, size: int, export_rights: int) -> Tuple[int, str]:
        """Master password (type 0x91) generated on the card from its own randomness and
        `entropy`. Returns (sid, fingerprint)."""
        raise NotImplementedError

    def derive_master_password(self, sid: int, salt: bytes) -> bytes:
        """HMAC-SHA512 computed by the card over master password `sid`, with `salt` as the
        HMAC key (64 bytes). The card signs the result; the backend checks the signature."""
        raise NotImplementedError

    def applet_version(self) -> Optional[Tuple[int, int, int, int]]:
        """(protocol major, protocol minor, applet major, applet minor) of the Seedkeeper applet
        of the inserted card (pysatochip's card_get_status(), no PIN needed); None if there is
        no card or it cannot be read."""
        return None

    def memory_status(self) -> Dict[str, int]:
        """Secrets and memory of the card, as pysatochip's seedkeeper_get_status():
        'nb_secrets', 'total_memory' and 'free_memory' (bytes)."""
        raise NotImplementedError

    # FIDO2 applet (Seedkeeper Pro), used by the passkey bridge on Linux (passkeys.py).
    # The card has no logical channels: selecting the FIDO applet deselects the Seedkeeper
    # applet, which logs its PIN out.

    supports_fido = False

    def fido_select(self) -> bytes:
        """Select the FIDO applet; its SELECT response. Raises CardError if there is none."""
        raise CardError("no FIDO applet")

    def fido_transmit(self, apdu: bytes) -> Tuple[bytes, int]:
        """Send one APDU to the FIDO applet, selecting it first if needed; (data, status word)."""
        raise CardError("no FIDO applet")

    def fido_hold(self, seconds: Optional[float]) -> None:
        """Keep the FIDO applet selected for `seconds` from now (None: until the next call),
        so a passkey ceremony (PIN token, then the operation) is not interrupted. Seedkeeper
        commands wait for the end of the hold."""

    def fido_release(self, force: bool = False) -> None:
        """If the hold has ended (or `force`), select the Seedkeeper applet again and log back in
        with the PIN kept for that purpose (keep_pin)."""

    def close(self) -> None:
        pass


def fingerprint_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:8]


class MockCard(CardBackend):
    """In-memory Seedkeeper. If `path` is given, secrets persist in a JSON file
    (plaintext: for development only)."""

    MAX_TRIES = 5
    TOTAL_MEMORY = 8192  # bytes; each secret uses its label, data and a header (approximation)
    SECRET_OVERHEAD = 16

    def __init__(self, pin: str = "123456", path: Optional[Path] = None, present: bool = True):
        self._pin = pin
        self._path = Path(path) if path else None
        self._present = present
        self._unlocked = False
        self._tries = self.MAX_TRIES
        self._secrets: Dict[int, Tuple[SecretHeader, bytes]] = {}
        self._next_sid = 1
        self._authentikey = os.urandom(65)
        self.export_count = 0
        self.derive_count = 0
        self._reset_pending = False
        self._load()

    # test helpers
    def insert(self):
        self._present = True

    def remove(self):
        self._present = False
        self._unlocked = False

    def tamper(self, sid: int, data: bytes) -> None:
        """Replace the data but keep the header (and its fingerprint)."""
        header, _ = self._secrets[sid]
        self._secrets[sid] = (header, data)

    def reset_by_other_program(self) -> None:
        """Like Satochip-Utils resetting the card: the session (PIN) is lost and the next
        command reports CardReset, as PysatochipCard does after reconnecting."""
        self._unlocked = False
        self._reset_pending = True

    def relabel(self, sid: int, label: bytes) -> None:
        """Change the label of a secret, as another tool could between index and export."""
        header, data = self._secrets[sid]
        header.label = label

    # persistence
    def _load(self):
        if not self._path or not self._path.exists():
            return
        state = json.loads(self._path.read_text())
        self._authentikey = bytes.fromhex(state["authentikey"])
        for item in state["secrets"]:
            label = bytes.fromhex(item["label_hex"]) if "label_hex" in item else item.get("label", "").encode()
            header = SecretHeader(item["sid"], item["type"], item.get("subtype", 0), label, item["fingerprint"],
                                  item.get("export_rights", EXPORT_ALLOWED))
            self._secrets[header.sid] = (header, bytes.fromhex(item["data"]))
        self._next_sid = max(self._secrets, default=0) + 1

    def _save(self):
        if not self._path:
            return
        state = {
            "authentikey": self._authentikey.hex(),
            "secrets": [dict(sid=h.sid, type=h.type, subtype=h.subtype, label_hex=h.label.hex(),
                             fingerprint=h.fingerprint, export_rights=h.export_rights, data=d.hex())
                        for h, d in self._secrets.values()],
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=1))
        os.chmod(tmp, 0o600)
        os.replace(tmp, self._path)

    def _require_unlocked(self):
        if not self._present:
            raise CardNotPresent("no card")
        if self._reset_pending:
            self._reset_pending = False
            raise CardReset("card was reset by another program")
        if not self._unlocked:
            raise CardLocked("PIN required")

    def is_present(self) -> bool:
        return self._present

    def pin_tries_left(self) -> Optional[int]:
        return self._tries

    def verify_pin(self, pin: str) -> None:
        if not self._present:
            raise CardNotPresent("no card")
        self._reset_pending = False  # the real backend reconnects and retries the PIN
        if self._tries == 0:
            raise PinBlocked("PIN blocked")
        if pin != self._pin:
            self._tries -= 1
            if self._tries == 0:
                raise PinBlocked("PIN blocked")
            raise WrongPin(self._tries)
        self._tries = self.MAX_TRIES
        self._unlocked = True

    def logout(self) -> None:
        self._unlocked = False

    def card_id(self) -> str:
        self._require_unlocked()
        return hashlib.sha256(self._authentikey).hexdigest()

    def list_headers(self) -> List[SecretHeader]:
        self._require_unlocked()
        return [h for h, _ in self._secrets.values()]

    def export_secret(self, sid: int) -> ExportedSecret:
        self._require_unlocked()
        if sid not in self._secrets:
            raise CardError("secret not found")
        header, data = self._secrets[sid]
        self.export_count += 1
        return ExportedSecret(data, fingerprint_of(data), SecretHeader(**vars(header)))

    def import_secret(self, secret_type: int, subtype: int, label: bytes, data: bytes) -> Tuple[int, str]:
        self._require_unlocked()
        if len(label) > 127:
            raise CardError("label too long")
        sid = self._next_sid
        self._next_sid += 1
        header = SecretHeader(sid, secret_type, subtype, bytes(label), fingerprint_of(data), EXPORT_ALLOWED)
        self._secrets[sid] = (header, data)
        self._save()
        return sid, header.fingerprint

    def delete_secret(self, sid: int) -> bool:
        self._require_unlocked()
        removed = self._secrets.pop(sid, None) is not None
        self._save()
        return removed

    def generate_master_password(self, label: str, entropy: bytes, size: int, export_rights: int) -> Tuple[int, str]:
        self._require_unlocked()
        if not 16 <= size <= 64 or len(entropy) > size:
            raise CardError("invalid size or entropy")
        # as the applet: the secret is SHA-512(entropy | card randomness), cut to `size` bytes
        secret = hashlib.sha512(bytes(entropy) + os.urandom(size)).digest()[:size]
        data = bytes([size]) + secret
        sid = self._next_sid
        self._next_sid += 1
        header = SecretHeader(sid, SECRET_TYPE_MASTER_PASSWORD, 0x00, label.encode("utf-8"), fingerprint_of(data),
                              export_rights)
        self._secrets[sid] = (header, data)
        self._save()
        return sid, header.fingerprint

    def derive_master_password(self, sid: int, salt: bytes) -> bytes:
        self._require_unlocked()
        if sid not in self._secrets:
            raise CardError("secret not found")
        header, data = self._secrets[sid]
        if header.type != SECRET_TYPE_MASTER_PASSWORD:
            raise CardError("wrong secret type")
        if header.export_rights & EXPORT_MASK != EXPORT_ALLOWED:
            raise CardError("derivation not allowed by the export rights of this master password")
        if len(salt) > 128:
            raise CardError("salt too long")
        self.derive_count += 1
        return hmac.new(bytes(salt), data[1:1 + data[0]], hashlib.sha512).digest()

    def applet_version(self) -> Optional[Tuple[int, int, int, int]]:
        return (0, 2, 0, 1) if self._present else None

    def memory_status(self) -> Dict[str, int]:
        self._require_unlocked()
        used = sum(len(h.label) + len(d) + self.SECRET_OVERHEAD for h, d in self._secrets.values())
        return {"nb_secrets": len(self._secrets), "total_memory": self.TOTAL_MEMORY,
                "free_memory": max(self.TOTAL_MEMORY - used, 0)}


def _is_card_reset(exc: Exception) -> bool:
    """PC/SC SCARD_W_RESET_CARD (0x80100068): another program reset the card."""
    try:
        from smartcard.Exceptions import CardConnectionException
        from smartcard.scard import SCARD_W_RESET_CARD
    except ImportError:
        return False
    if not isinstance(exc, CardConnectionException):
        return False
    hresult = getattr(exc, "hresult", None)
    return (hresult is not None and (hresult & 0xFFFFFFFF) == (SCARD_W_RESET_CARD & 0xFFFFFFFF)) \
        or "was reset" in str(exc)


class _ConnectorEvents:
    """pysatochip 'client' callbacks. After insertion, pysatochip's monitor thread marks the
    card present, selects the Seedkeeper applet and reads its status, then calls
    request('update_status', True). Before that, commands fail (e.g. 0x6E00), and a card
    without the Seedkeeper applet never gets there."""

    def __init__(self, card: "PysatochipCard"):
        self.card = card
        self.cc = None  # set by CardConnector

    def request(self, method, *args):
        if method == "update_status":
            self.card._ready = bool(args and args[0])
        elif method == "show_error":
            logger.warning("card: %s", args[0] if args else "")


class PysatochipCard(CardBackend):
    """Seedkeeper through pysatochip. pysatochip watches PC/SC for card insertion
    and removal, selects the Seedkeeper applet and opens the secure channel lazily."""

    FIDO_AID = bytes.fromhex("A0000006472F0001")
    MAX_HOLD_WAIT = 120.0  # a Seedkeeper command waits at most this long for a passkey ceremony

    def __init__(self):
        self._lock = threading.RLock()
        self._hold_ended = threading.Condition(self._lock)
        self._cc = None
        self._ready = False  # Seedkeeper applet selected after the last insertion
        self._card_id: Optional[str] = None
        self._applet_version: Optional[Tuple[int, int, int, int]] = None  # of the inserted card
        # Keep the PIN in pysatochip's cache after a successful check, to log back in after the
        # FIDO applet was used. Set by the passkey bridge only; pysatochip drops the cache when
        # the card is removed, and logout() (agent locked or stopped) drops it too.
        self.keep_pin = False
        self._fido_selected = False  # the FIDO applet is selected instead of the Seedkeeper one
        self._fido_hold_until = 0.0
        self._connect()

    supports_fido = True

    def _connect(self) -> bool:
        """Create the connector; retried on each presence check while PC/SC is unavailable."""
        if self._cc is not None:
            return True
        try:
            from pysatochip.CardConnector import CardConnector  # needs pyscard
            self._cc = CardConnector(client=_ConnectorEvents(self), card_filter=["seedkeeper"])
            return True
        except Exception as exc:
            logger.warning("PC/SC not available (is pcscd running?): %r", exc)
            return False

    def _errors(self):
        from pysatochip import CardConnector as m
        return m

    def is_present(self) -> bool:
        with self._lock:
            if not self._connect():
                return False
            if not (self._cc.card_present and self._cc.cardservice is not None):
                self._ready = False
                self._applet_version = None
                self._fido_selected = False
                self._fido_hold_until = 0.0
                return False
            return self._ready

    def pin_tries_left(self) -> Optional[int]:
        with self._lock:
            if not self.is_present():
                return None
            try:
                self._seedkeeper_selected()
                _, _, _, status = self._cc.card_get_status()
                self._keep_applet_version(status)
                return status.get("PIN0_remaining_tries")
            except Exception as exc:  # status is informative only
                logger.debug("card_get_status failed: %r", exc)
                return None

    def verify_pin(self, pin: str) -> None:
        m = self._errors()
        with self._lock:
            if not self.is_present():
                raise CardNotPresent("no card")
            verified = False
            try:
                self._seedkeeper_selected()
                try:
                    self._cc.card_verify_PIN_simple(pin)
                except Exception as exc:
                    if not _is_card_reset(exc):
                        raise
                    self._recover_after_reset()  # raises CardNotPresent if that fails
                    self._cc.card_verify_PIN_simple(pin)
                verified = True
            except m.WrongPinError as exc:
                raise WrongPin(getattr(exc, "pin_left", -1)) from exc
            except m.PinBlockedError as exc:
                raise PinBlocked(str(exc)) from exc
            except m.CardNotPresentError as exc:
                raise CardNotPresent(str(exc)) from exc
            except m.CardSetupNotDoneError as exc:
                raise CardError("Card setup not done: initialise it with Satochip-Utils") from exc
            except CardError:
                raise
            except Exception as exc:  # PC/SC failure, unexpected status word...
                raise CardError(f"Cannot verify the PIN: {exc}") from exc
            finally:
                # pysatochip caches the PIN to replay it; the agent re-prompts instead, unless
                # the passkey bridge needs it to log back in after using the FIDO applet.
                if not (verified and self.keep_pin):
                    self._cc.set_pin(0, None)
            self._card_id = None

    def logout(self) -> None:
        with self._lock:
            self._card_id = None
            # With the FIDO applet selected, the Seedkeeper applet is already logged out (and
            # the logout command would go to the FIDO applet): only forget the PIN.
            if self.is_present() and not self._fido_selected:
                try:
                    self._cc.card_logout_all()
                except Exception as exc:
                    logger.debug("logout failed: %r", exc)
            if self._cc is not None:
                self._cc.set_pin(0, None)

    def _call(self, fn, *args):
        """Run a card command, mapping 'PIN required' (0x9C06) to CardLocked."""
        m = self._errors()
        if not self.is_present():
            raise CardNotPresent("no card")
        try:
            self._seedkeeper_selected()
            return fn(*args)
        except CardError:
            raise
        except m.CardNotPresentError as exc:
            raise CardNotPresent(str(exc)) from exc
        except m.PinRequiredError as exc:
            # 0x9C06 with no cached PIN: the card session was reset, e.g. by
            # another program selecting the applet.
            raise CardLocked("PIN required") from exc
        except m.UnexpectedSW12Error as exc:
            if "0x9c06" in str(exc).lower():
                raise CardLocked("PIN required") from exc
            if "0x9c01" in str(exc).lower():
                raise CardFull("Not enough memory on the card") from exc
            raise CardError(str(exc)) from exc
        except m.SeedKeeperError as exc:
            raise CardError(str(exc)) from exc
        except ValueError as exc:  # e.g. malformed structured label refused before import
            raise CardError(str(exc)) from exc
        except Exception as exc:
            if _is_card_reset(exc):
                self._recover_after_reset()
                raise CardReset("card was reset by another program") from exc
            from smartcard.Exceptions import SmartcardException
            if isinstance(exc, SmartcardException):  # e.g. card removed during the command
                raise CardNotPresent(str(exc)) from exc
            raise

    # ------------------------------------------------------------- FIDO applet

    def _raw(self, apdu: bytes) -> Tuple[bytes, int]:
        """Plain APDU on the basic channel, outside pysatochip (no secure channel)."""
        try:
            response, sw1, sw2 = self._cc.cardservice.connection.transmit(list(apdu))
        except Exception as exc:
            self._fido_selected = False
            if _is_card_reset(exc):
                # another program reset the card: the Seedkeeper session is lost for good
                self._cc.set_pin(0, None)
                self._recover_after_reset()
                raise CardReset("card was reset by another program") from exc
            from smartcard.Exceptions import SmartcardException
            if isinstance(exc, SmartcardException):
                raise CardNotPresent(str(exc)) from exc
            raise CardError(str(exc)) from exc
        return bytes(response), (sw1 << 8) | sw2

    def fido_select(self) -> bytes:
        with self._lock:
            if not self.is_present():
                raise CardNotPresent("no card")
            # A SELECT of an AID the card does not have leaves the current applet selected
            data, sw = self._raw(b"\x00\xa4\x04\x00" + bytes([len(self.FIDO_AID)]) + self.FIDO_AID + b"\x00")
            if sw != 0x9000:
                raise CardError(f"no FIDO applet on this card (status {sw:#06x})")
            self._fido_selected = True
            return data

    def fido_transmit(self, apdu: bytes) -> Tuple[bytes, int]:
        with self._lock:
            if not self.is_present():
                raise CardNotPresent("no card")
            if not self._fido_selected:
                self.fido_select()
            return self._raw(apdu)

    def fido_hold(self, seconds: Optional[float]) -> None:
        with self._lock:
            self._fido_hold_until = float("inf") if seconds is None else time.monotonic() + seconds
            self._hold_ended.notify_all()

    def fido_release(self, force: bool = False) -> None:
        with self._lock:
            if not self._fido_selected or not self.is_present():
                return
            if not force and time.monotonic() < self._fido_hold_until:
                return
            self._restore_seedkeeper()

    def _seedkeeper_selected(self) -> None:
        """Before each Seedkeeper command (lock held): wait for the end of a passkey ceremony,
        then select the Seedkeeper applet again if the FIDO applet was used."""
        if not self._fido_selected:
            return
        deadline = time.monotonic() + self.MAX_HOLD_WAIT
        while self._fido_selected:
            remaining = min(self._fido_hold_until, deadline) - time.monotonic()
            if remaining <= 0:
                break
            self._hold_ended.wait(remaining)
        if self._fido_selected and self.is_present():
            self._restore_seedkeeper()

    def _restore_seedkeeper(self) -> None:
        """Select the Seedkeeper applet (pysatochip drops its secure channel, and opens a new
        one on the next command) and log in again with the kept PIN, if any."""
        self._fido_selected = False
        self._fido_hold_until = 0.0
        self._hold_ended.notify_all()
        try:
            self._cc.card_select()
        except Exception as exc:
            self._cc.set_pin(0, None)
            if _is_card_reset(exc):
                self._recover_after_reset()
                raise CardReset("card was reset by another program") from exc
            raise CardError(f"cannot select the Seedkeeper applet again: {exc}") from exc
        if self._cc.pin is None:
            return  # locked: the next command reports it
        try:
            self._cc.card_verify_PIN_simple()  # the kept PIN
        except Exception as exc:
            # e.g. the PIN was changed with another program: the next command asks for it
            logger.warning("cannot log in again after using the FIDO applet: %r", exc)
            self._cc.set_pin(0, None)

    def _recover_after_reset(self) -> None:
        """Reconnect after another program reset the card, without resetting it again (that
        would break the other program's session too), and select the applet. The PIN and
        the secure channel are lost; the secure channel is rebuilt on the next command."""
        from smartcard.scard import SCARD_LEAVE_CARD
        logger.warning("card was reset by another program: reconnecting")
        self._card_id = None
        try:
            self._cc.cardservice.connection.reconnect(disposition=SCARD_LEAVE_CARD)
            self._cc.card_select()  # also drops the old secure channel
            self._cc.card_get_status()
        except Exception as exc:
            self._ready = False
            raise CardNotPresent(f"cannot reconnect to the card after a reset: {exc}") from exc

    def card_id(self) -> str:
        with self._lock:
            if self._card_id is None:
                authentikey = self._call(self._cc.card_export_authentikey)
                raw = authentikey.get_public_key_bytes(compressed=False)
                self._card_id = hashlib.sha256(raw).hexdigest()
            return self._card_id

    @staticmethod
    def _header(h: dict) -> SecretHeader:
        # The agent decodes the raw label itself (SecretHeader.meta) rather than using
        # pysatochip's 'label_dict', so the mock and the real card go through the same code.
        return SecretHeader(h["id"], h["type"], h.get("subtype", 0), bytes(h.get("label_list", [])),
                            h.get("fingerprint", ""), h.get("export_rights", 0))

    def list_headers(self) -> List[SecretHeader]:
        with self._lock:
            headers = self._call(self._cc.seedkeeper_list_secret_headers)
        return [self._header(h) for h in headers]

    def export_secret(self, sid: int) -> ExportedSecret:
        with self._lock:
            # pysatochip verifies the authentikey signature over header + data, and the
            # fingerprint of the data against the header
            result = self._call(self._cc.seedkeeper_export_secret, sid)
        return ExportedSecret(bytes(result["secret_list"]), result["fingerprint_from_secret"],
                              self._header(result))

    def import_secret(self, secret_type: int, subtype: int, label: bytes, data: bytes) -> Tuple[int, str]:
        with self._lock:
            try:
                header = self._cc.make_header(secret_type, EXPORT_ALLOWED, list(label), subtype)
            except ValueError as exc:
                raise CardError(str(exc)) from exc
            return self._call(self._cc.seedkeeper_import_secret,
                              {"header": header, "secret_list": list(data)})

    def delete_secret(self, sid: int) -> bool:
        with self._lock:
            _, _, _, result = self._call(self._cc.seedkeeper_reset_secret, sid)
        return bool(result.get("is_reset"))

    def applet_version(self) -> Optional[Tuple[int, int, int, int]]:
        with self._lock:
            if not self.is_present():
                return None
            if self._applet_version is None:  # e.g. PIN window not opened at insertion
                try:
                    self._seedkeeper_selected()
                    _, _, _, status = self._cc.card_get_status()
                    self._keep_applet_version(status)
                except Exception as exc:  # informative only
                    logger.debug("card_get_status failed: %r", exc)
            return self._applet_version

    def _keep_applet_version(self, status: dict) -> None:
        """Remember the applet version from a card_get_status() made for another reason (the
        PIN tries shown in the PIN window at insertion), so About does not read the card."""
        try:
            self._applet_version = tuple(status[k] for k in (
                "protocol_major_version", "protocol_minor_version",
                "applet_major_version", "applet_minor_version"))
        except KeyError:
            pass

    def memory_status(self) -> Dict[str, int]:
        with self._lock:
            _, _, _, status = self._call(self._cc.seedkeeper_get_status)
        return {k: status[k] for k in ("nb_secrets", "total_memory", "free_memory")}

    @staticmethod
    def _status_error(sw1: int, sw2: int, what: str) -> CardError:
        sw = (sw1 << 8) | sw2
        if sw == 0x9C01:
            return CardFull("Not enough memory on the card")
        if sw == 0x9C06:
            return CardLocked("PIN required")
        if sw == 0x9C31:
            return CardError(f"{what}: not allowed by the export rights of the master password "
                             "(derivation needs plain export allowed, 0x01)")
        if sw == 0x9C38:
            return CardError(f"{what}: not a master password")
        if sw == 0x9C08:
            return CardError(f"{what}: secret not found")
        return CardError(f"{what}: card error {sw:#06x}")

    def generate_master_password(self, label: str, entropy: bytes, size: int, export_rights: int) -> Tuple[int, str]:
        with self._lock:
            _, sw1, sw2, result = self._call(self._cc.seedkeeper_generate_random_secret,
                                             SECRET_TYPE_MASTER_PASSWORD, 0x00, size, export_rights, label,
                                             0x00, bytes(entropy))
        if result.get("id") is None:
            raise self._status_error(sw1, sw2, "Cannot create the master password")
        return result["id"], result["fingerprint"]

    def derive_master_password(self, sid: int, salt: bytes) -> bytes:
        with self._lock:
            # pysatochip checks the authentikey signature over the result
            _, sw1, sw2, result = self._call(self._cc.seedkeeper_derive_master_password, bytes(salt), sid)
        if "derived_data_list" not in result:
            raise self._status_error(sw1, sw2, "Cannot derive the master password")
        return bytes(result["derived_data_list"])

    def close(self) -> None:
        if self._cc is None:
            return
        try:
            self._cc.cardmonitor.deleteObserver(self._cc.cardobserver)
        except Exception:
            pass
