"""keepassxc-protocol subset spoken with the extension.

Changes from KeePassXC:
- get-logins returns entries without passwords (uuid = secret ID).
- get-credential (new) returns one password, after the agent re-checks the match.
- check-password (new) tells whether a submitted password is the one saved for the login.
- get-credit-cards (new) lists the credit cards from their labels (name, first and last digits);
  get-credit-card (new) returns the number, expiry date and code of one of them; set-credit-card (new)
  saves a card submitted in a page.
- get-identities (new) lists the identities from their labels, with the attributes the label gives
  (name, email...); get-identity (new) returns every autocomplete attribute of one of them.
- get-databasehash returns SHA-256 of the card's authentikey.
- passkeys, groups, TOTP and Auto-Type are not supported.

Requests arrive as JSON objects; handle() returns the JSON reply (or None).
Replies to encrypted requests are NaCl boxes under the incremented nonce.
Errors are sent in clear, as KeePassXC does: {action, errorCode, error}.
"""

import base64
import json
import logging
import secrets
import string
import threading
from dataclasses import dataclass
from typing import Optional

from nacl.exceptions import CryptoError
from nacl.public import Box, PrivateKey, PublicKey

from . import __version__, identity
from .constants import ERROR_MESSAGES, ErrorCode
from .credit_card import CreditCardData
from .derived_index import is_entry_id
from .session import AgentError, Session

logger = logging.getLogger(__name__)

NONCE_SIZE = 24
KEY_SIZE = 32

UNSUPPORTED_ACTIONS = {
    "get-database-groups", "create-new-group", "get-totp", "request-autotype",
    "passkeys-get", "passkeys-register", "get-logins-count",
}


def b64d(value, size: Optional[int] = None) -> bytes:
    if not isinstance(value, str):
        raise ValueError("expected base64 string")
    raw = base64.b64decode(value, validate=True)
    if size is not None and len(raw) != size:
        raise ValueError("wrong length")
    return raw


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def increment_nonce(nonce: bytes) -> bytes:
    """libsodium sodium_increment: little-endian increment, as the extension does."""
    out = bytearray(nonce)
    carry = 1
    for i in range(len(out)):
        carry += out[i]
        out[i] = carry & 0xFF
        carry >>= 8
    return bytes(out)


def error_reply(action: str, code: int, message: str = "") -> dict:
    return {"action": action, "errorCode": code, "error": message or ERROR_MESSAGES.get(code, "Error")}


@dataclass
class ClientKeys:
    host_key: PrivateKey
    client_key: PublicKey

    @property
    def box(self) -> Box:
        return Box(self.host_key, self.client_key)


class ProtocolHandler:
    """One per agent. Client keys are indexed by clientID, which identifies one
    extension session; a connection (one browser) may carry several."""

    def __init__(self, session: Session):
        self.session = session
        self._clients = {}
        self._lock = threading.Lock()

    def forget_clients(self, client_ids) -> None:
        with self._lock:
            for cid in client_ids:
                self._clients.pop(cid, None)

    # ------------------------------------------------------------------ entry

    def handle(self, request: dict, browser: str = "Browser") -> Optional[dict]:
        action = request.get("action")
        if not isinstance(action, str) or not action:
            return error_reply("", ErrorCode.INCORRECT_ACTION, "Missing action")
        try:
            if action == "change-public-keys":
                return self._change_public_keys(request)
            if action in UNSUPPORTED_ACTIONS:
                return error_reply(action, ErrorCode.INCORRECT_ACTION)

            handler = getattr(self, "_do_" + action.replace("-", "_"), None)
            if handler is None:
                return error_reply(action, ErrorCode.INCORRECT_ACTION)

            client_id, keys, nonce, message = self._decrypt(request)
            if message.get("action") != action:
                return error_reply(action, ErrorCode.INCORRECT_ACTION, "Action mismatch")
            reply = handler(message, request, browser)
            return self._encrypt(action, keys, nonce, reply)
        except AgentError as exc:
            return error_reply(action, exc.code, exc.message)
        except Exception:
            logger.exception("error handling %s", action)
            return error_reply(action, ErrorCode.UNKNOWN_ERROR)

    # ----------------------------------------------------------------- crypto

    def _change_public_keys(self, request: dict) -> dict:
        action = "change-public-keys"
        try:
            client_pk = PublicKey(b64d(request.get("publicKey"), KEY_SIZE))
            nonce = b64d(request.get("nonce"), NONCE_SIZE)
            client_id = request.get("clientID")
            if not isinstance(client_id, str) or not client_id:
                raise ValueError("clientID")
        except (ValueError, TypeError):
            return error_reply(action, ErrorCode.CLIENT_PUBLIC_KEY_NOT_RECEIVED)
        host_key = PrivateKey.generate()
        with self._lock:
            self._clients[client_id] = ClientKeys(host_key, client_pk)
        return {
            "action": action,
            "version": __version__,
            "publicKey": b64e(bytes(host_key.public_key)),
            "nonce": b64e(increment_nonce(nonce)),
            "success": "true",
        }

    def _decrypt(self, request: dict):
        action = request["action"]
        client_id = request.get("clientID")
        with self._lock:
            keys = self._clients.get(client_id)
        if keys is None:
            raise AgentError(ErrorCode.PUBLIC_KEY_NOT_FOUND, "Unknown client: exchange keys first")
        try:
            nonce = b64d(request.get("nonce"), NONCE_SIZE)
            ciphertext = b64d(request.get("message"))
        except (ValueError, TypeError):
            raise AgentError(ErrorCode.EMPTY_MESSAGE_RECEIVED) from None
        try:
            plaintext = keys.box.decrypt(ciphertext, nonce)
            message = json.loads(plaintext.decode("utf-8"))
        except (CryptoError, ValueError):
            logger.warning("%s: cannot decrypt message", action)
            raise AgentError(ErrorCode.CANNOT_DECRYPT_MESSAGE) from None
        if not isinstance(message, dict):
            raise AgentError(ErrorCode.CANNOT_DECRYPT_MESSAGE)
        return client_id, keys, nonce, message

    def _encrypt(self, action: str, keys: ClientKeys, nonce: bytes, reply: dict) -> dict:
        reply_nonce = increment_nonce(nonce)
        body = {"version": __version__, "success": "true", "nonce": b64e(reply_nonce)}
        body.update(reply)
        ciphertext = keys.box.encrypt(json.dumps(body).encode("utf-8"), reply_nonce).ciphertext
        return {"action": action, "message": b64e(ciphertext), "nonce": b64e(reply_nonce)}

    # --------------------------------------------------------------- helpers

    def _require_association(self, message: dict) -> str:
        card_id = self.session.card_id()
        keys = message.get("keys")
        if not isinstance(keys, list):
            keys = [{"id": message.get("id"), "key": message.get("key")}]
        for item in keys:
            if isinstance(item, dict) and self.session.config.is_associated(card_id, item.get("id"), item.get("key")):
                return card_id
        raise AgentError(ErrorCode.ASSOCIATION_FAILED)

    def _hash_or_unlock(self, request: dict, browser: str) -> str:
        if not self.session.unlocked:
            if request.get("triggerUnlock") == "true":
                self.session.request_unlock(browser)
            raise AgentError(ErrorCode.DATABASE_NOT_OPENED)
        return self.session.card_id()

    @staticmethod
    def _str(message: dict, key: str, required: bool = True) -> Optional[str]:
        value = message.get(key)
        if value is None and not required:
            return None
        if not isinstance(value, str) or (required and not value):
            raise AgentError(ErrorCode.NO_URL_PROVIDED if "url" in key.lower() else ErrorCode.UNKNOWN_ERROR,
                             f"Missing {key}")
        return value

    @staticmethod
    def _sid(message: dict):
        """Secret ID (int) of a card entry, or id (str, "d-...") of a derived entry."""
        value = message.get("uuid", message.get("sid"))
        if is_entry_id(value):
            return value
        try:
            return int(value)
        except (TypeError, ValueError):
            raise AgentError(ErrorCode.NO_VALID_UUID_PROVIDED) from None

    # ---------------------------------------------------------------- actions

    def _do_get_databasehash(self, message, request, browser):
        return {"action": "hash", "hash": self._hash_or_unlock(request, browser)}

    def _do_associate(self, message, request, browser):
        card_id = self._hash_or_unlock(request, browser)
        key = self._str(message, "key")
        id_key = self._str(message, "idKey")
        with self._lock:
            keys = self._clients.get(request.get("clientID"))
        if keys is None or b64e(bytes(keys.client_key)) != key:
            raise AgentError(ErrorCode.ASSOCIATION_FAILED, "Key mismatch")
        accepted, _ = self.session.ui.confirm(
            "Connect a browser?",
            f"{browser} asks to use your Seedkeeper card for website logins.\n"
            "Only accept if you just started this from the browser extension.")
        if not accepted:
            raise AgentError(ErrorCode.ACTION_CANCELLED_OR_DENIED, "Association refused")
        assoc_id = self.session.ui.ask_text("Name this browser", "Name for this connection:", browser) or browser
        assoc_id = assoc_id.strip()[:64] or browser
        self.session.config.add_association(card_id, assoc_id, id_key, browser)
        return {"hash": card_id, "id": assoc_id}

    def _do_test_associate(self, message, request, browser):
        card_id = self._hash_or_unlock(request, browser)
        assoc_id = self._str(message, "id")
        key = self._str(message, "key")
        if not self.session.config.is_associated(card_id, assoc_id, key):
            raise AgentError(ErrorCode.ASSOCIATION_FAILED)
        return {"hash": card_id, "id": assoc_id}

    def _do_get_logins(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        url = self._str(message, "url")
        submit_url = self._str(message, "submitUrl", required=False)
        matches = self.session.find_logins(url, submit_url)
        entries = [{
            "uuid": str(m["sid"]),
            "login": m["login"],
            "name": m["name"],
            "password": "",
            "group": "Seedkeeper",
            "stringFields": [],
            "rank": m["rank"],
            "autoFill": "true" if m["autoFill"] else "false",
            "warnings": m["warnings"],
        } for m in matches]
        return {"count": str(len(entries)), "entries": entries, "hash": card_id}

    def _do_get_credential(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        sid = self._sid(message)
        url = self._str(message, "url")
        submit_url = self._str(message, "submitUrl", required=False)
        manual = message.get("manual") == "true"
        credential = self.session.get_credential(sid, url, submit_url, manual, browser)
        return {"uuid": str(sid), "login": credential.login, "password": credential.password, "hash": card_id}

    def _do_check_password(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        url = self._str(message, "url")
        submit_url = self._str(message, "submitUrl", required=False)
        login = message.get("login") or ""
        password = message.get("password") or ""
        if not isinstance(login, str) or not isinstance(password, str):
            raise AgentError(ErrorCode.UNKNOWN_ERROR, "Invalid login or password")
        known = self.session.check_password(url, submit_url, login, password, browser)
        return {"known": "true" if known else "false", "hash": card_id}

    def _do_set_login(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        url = self._str(message, "url")
        login = message.get("login") or ""
        password = self._str(message, "password")
        if not isinstance(login, str):
            raise AgentError(ErrorCode.UNKNOWN_ERROR, "Invalid login")
        sid = self._sid(message) if message.get("uuid") else None
        self.session.save_login(url, login, password, sid, browser)
        return {"count": None, "entries": None, "error": "success", "hash": card_id}

    def _do_get_credit_cards(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        cards = [{
            "uuid": str(c.sid),
            "title": c.label.title(),
            "descriptor": c.label.descriptor,
            "name": c.label.name,
            "firstDigits": c.label.first_digits,
            "lastDigits": c.label.last_digits,
        } for c in self.session.list_credit_cards()]
        return {"count": str(len(cards)), "cards": cards, "hash": card_id}

    def _do_get_credit_card(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        sid = self._sid(message)
        if not isinstance(sid, int):
            raise AgentError(ErrorCode.NO_VALID_UUID_PROVIDED)
        url = self._str(message, "url")
        frame_url = self._str(message, "frameUrl", required=False)
        label, data = self.session.get_credit_card(sid, url, frame_url, browser)
        return {"uuid": str(sid), "name": label.name, "number": data.number, "exp": data.exp, "csc": data.csc,
                "givenName": data.given_name, "additionalName": data.additional_name,
                "familyName": data.family_name, "hash": card_id}

    def _do_set_credit_card(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        url = self._str(message, "url")
        values = {key: message.get(key) or "" for key in (
            "name", "givenName", "additionalName", "familyName", "number", "exp", "csc")}
        if not all(isinstance(v, str) for v in values.values()):
            raise AgentError(ErrorCode.UNKNOWN_ERROR, "Invalid credit card")
        data = CreditCardData(number=values["number"], exp=values["exp"], csc=values["csc"],
                              given_name=values["givenName"], additional_name=values["additionalName"],
                              family_name=values["familyName"])
        entry = self.session.save_credit_card(url, values["name"], data, browser)
        return {"uuid": str(entry.sid), "title": entry.label.title(), "hash": card_id}

    def _do_get_identities(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        identities = [{
            "uuid": str(i.sid),
            "title": identity.title(i.header),
            "label": i.header.label,
            "attributes": identity.header_attributes(i.header),
        } for i in self.session.list_identities()]
        return {"count": str(len(identities)), "identities": identities, "hash": card_id}

    def _do_get_identity(self, message, request, browser):
        self._hash_or_unlock(request, browser)
        card_id = self._require_association(message)
        sid = self._sid(message)
        if not isinstance(sid, int):
            raise AgentError(ErrorCode.NO_VALID_UUID_PROVIDED)
        url = self._str(message, "url")
        frame_url = self._str(message, "frameUrl", required=False)
        found = self.session.get_identity(sid, url, frame_url, browser)
        return {"uuid": str(sid), "attributes": identity.autocomplete(found), "hash": card_id}

    def _do_lock_database(self, message, request, browser):
        self.session.lock(f"locked from {browser}")
        return {"action": "lock-database"}

    def _do_generate_password(self, message, request, browser):
        # Seedkeeper: with the page url (and the login typed so far), the agent offers a
        # password derived from the master password on the card, which needs the association.
        url = message.get("url")
        password = None
        if isinstance(url, str) and url and self.session.unlocked:
            self._require_association(message)
            login = message.get("login")
            password = self.session.generate_password(url, login if isinstance(login, str) else "", browser)
        if password is None:
            password = generate_password(int(self.session.config.settings["password_generator_length"]))
        return {"password": password}


def generate_password(length: int = 24) -> str:
    """At least one of each class; symbols limited to ones most sites accept."""
    length = max(12, min(length, 128))
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!#$%&*+-.:=?@_~"]
    alphabet = "".join(classes)
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in cls for c in password) for cls in classes):
            return password
