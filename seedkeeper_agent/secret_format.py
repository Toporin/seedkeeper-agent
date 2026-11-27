"""Password secrets with metadata in the label (type 0x90, subtype 0x01).

Secret data:  [password_size(1) | password]
Header label: [descriptor_size(1) | descriptor | login_size(1) | login | url_size(1) | url]
Every field is UTF-8; label fields are optional but not all empty, and the label is at
most 127 bytes (applet MAX_LABEL_SIZE). Login and site can thus be read from the secret
headers without exporting any password.

The label is encoded and decoded by pysatochip (CardDataParser.encode_password_label /
decode_password_label). Password secrets with the default subtype (0x00) are deprecated
and ignored by the agent.

The url field holds a compact domain used for matching: the host in Punycode without a
leading "www.", plus ":port" when it is not the default one, e.g. "accounts.google.com".
"""

from dataclasses import dataclass
from typing import Optional

from pysatochip.CardDataParser import decode_password_label, encode_password_label
from pysatochip.JCconstants import SEEDKEEPER_PASSWORD_SUBTYPE_LABEL_WITH_META

from .constants import MAX_FIELD_BYTES, SECRET_TYPE_PASSWORD

SUBTYPE_LABEL_WITH_META = SEEDKEEPER_PASSWORD_SUBTYPE_LABEL_WITH_META


class SecretFormatError(ValueError):
    pass


@dataclass
class LabelMeta:
    descriptor: str = ""
    login: str = ""
    url: str = ""


def is_password_with_meta(secret_type: int, subtype: int) -> bool:
    return secret_type == SECRET_TYPE_PASSWORD and subtype == SUBTYPE_LABEL_WITH_META


def encode_label(meta: LabelMeta) -> bytes:
    try:
        return bytes(encode_password_label(meta.descriptor, meta.login, meta.url))
    except ValueError as exc:
        raise SecretFormatError(str(exc)) from exc


def decode_label(label: bytes) -> LabelMeta:
    try:
        fields = decode_password_label(label)
    except ValueError as exc:
        raise SecretFormatError(str(exc)) from exc
    return LabelMeta(descriptor=fields["descriptor"], login=fields["login"], url=fields["url"])


def label_from_dict(label_dict: Optional[dict]) -> Optional[LabelMeta]:
    """LabelMeta from pysatochip's header_dict['label_dict'] (None if absent or malformed)."""
    if not label_dict:
        return None
    return LabelMeta(descriptor=label_dict.get("descriptor", ""), login=label_dict.get("login", ""),
                     url=label_dict.get("url", ""))


def encode_password(password: str) -> bytes:
    raw = password.encode("utf-8")
    if not raw:
        raise SecretFormatError("password is empty")
    if len(raw) > MAX_FIELD_BYTES:
        raise SecretFormatError(f"password longer than {MAX_FIELD_BYTES} bytes")
    return bytes([len(raw)]) + raw


def decode_password(data: bytes) -> str:
    if not data or data[0] == 0 or 1 + data[0] > len(data):
        raise SecretFormatError("malformed password secret")
    try:
        return data[1:1 + data[0]].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecretFormatError("password is not valid UTF-8") from exc
