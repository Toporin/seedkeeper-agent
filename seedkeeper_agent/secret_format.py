"""Encoding of PASSWORD secrets and of the agent's label convention.

PASSWORD secret (Seedkeeper-Applet Specifications.md, SECRET_TYPE_PASSWORD):
    [password_size(1) | password | login_size(1) | login | url_size(1) | url]
login and url are optional; each field is UTF-8 and at most 255 bytes.

Label: "sk:<host>|<login-hint>", at most 127 bytes (applet MAX_LABEL_SIZE).
The host is stored in Punycode. A "=" before the host disables subdomain
matching for that entry. The login hint is truncated to fit and is only used
for display; the real login is the one inside the secret.
"""

from dataclasses import dataclass
from typing import List, Optional

from .constants import LABEL_PREFIX, MAX_FIELD_BYTES, MAX_LABEL_BYTES


class SecretFormatError(ValueError):
    pass


@dataclass
class PasswordSecret:
    password: str
    login: str = ""
    url: str = ""  # one or more URLs separated by spaces

    @property
    def urls(self) -> List[str]:
        return [u for u in self.url.split() if u]


def encode_password_secret(secret: PasswordSecret) -> bytes:
    fields = [secret.password, secret.login, secret.url]
    if not secret.password:
        raise SecretFormatError("password is empty")
    out = b""
    for value in fields:
        raw = value.encode("utf-8")
        if len(raw) > MAX_FIELD_BYTES:
            raise SecretFormatError(f"field longer than {MAX_FIELD_BYTES} bytes")
        out += bytes([len(raw)]) + raw
    return out


def decode_password_secret(data: bytes) -> PasswordSecret:
    values = []
    offset = 0
    while offset < len(data) and len(values) < 3:
        size = data[offset]
        offset += 1
        if offset + size > len(data):
            raise SecretFormatError("field length exceeds secret size")
        try:
            values.append(data[offset:offset + size].decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise SecretFormatError("field is not valid UTF-8") from exc
        offset += size
    if not values:
        raise SecretFormatError("empty secret")
    values += [""] * (3 - len(values))
    return PasswordSecret(password=values[0], login=values[1], url=values[2])


@dataclass
class LabelInfo:
    host: str
    login_hint: str
    exact_host: bool = False


def build_label(host: str, login: str, exact_host: bool = False) -> str:
    host_part = ("=" if exact_host else "") + host
    base = f"{LABEL_PREFIX}{host_part}|"
    if len(base.encode("utf-8")) > MAX_LABEL_BYTES:
        raise SecretFormatError("host too long for the card label")
    budget = MAX_LABEL_BYTES - len(base.encode("utf-8"))
    hint = login
    while len(hint.encode("utf-8")) > budget:
        hint = hint[:-1]
    return base + hint


def parse_label(label: str) -> Optional[LabelInfo]:
    if not label.startswith(LABEL_PREFIX):
        return None
    body = label[len(LABEL_PREFIX):]
    host, _, hint = body.partition("|")
    exact = host.startswith("=")
    if exact:
        host = host[1:]
    host = host.strip().lower()
    if not host or " " in host or "/" in host:
        return None
    return LabelInfo(host=host, login_hint=hint, exact_host=exact)
