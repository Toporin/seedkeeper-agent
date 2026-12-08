"""Identity secrets (type 0xC3, subtype 0x00), following the "SeedKeeper Identity Object Format".

Label header (127 bytes at most), read at unlock without exporting anything:
    LV[label] LV[email] LV[given-name] LV[family-name] LV[flags]
Secret data, exported only when a form needs more than the header:
    tel | address-line1 | postal-code | city | country | bday+language | address-line2 |
    additional-name | organization | organization-title | region | url | tel-extension

LV = 1-byte length then the bytes; trailing empty fields are omitted. Text is UTF-8 (NFC, no
control characters), digits are packed BCD with an F filler nibble, country and language are
2 ASCII letters. The encoder and decoder below come from the reference implementation
(seedkeeper_identity.py) and must stay byte-compatible with it, and with Satochip-Utils.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, List

IDENTITY_SUBTYPE = 0x00
LABEL_MAX = 127

SEX = {"": 0, "M": 1, "F": 2, "X": 3}
HONORIFIC = {"": 0, "Mr": 1, "Mrs": 2, "Ms": 3, "Miss": 4, "Mx": 5, "Dr": 6, "Prof": 7}
FLAG_FAMILY_FIRST = 0x20
FLAG_NO_SPACE = 0x40

# Attributes derived from the label header alone (spec: "Header = listing, secret = filling")
HEADER_ATTRIBUTES = ("name", "given-name", "family-name", "honorific-prefix", "email", "sex")


class IdentityFormatError(ValueError):
    pass


# --- primitives --------------------------------------------------------------

def encode_digits(s: str) -> bytes:
    if s and not (s.isascii() and s.isdigit()):
        raise IdentityFormatError("digits only")
    if len(s) % 2:
        s += "f"
    return bytes.fromhex(s)


def decode_digits(b: bytes) -> str:
    h = bytes(b).hex()
    if h.endswith("f"):
        h = h[:-1]
    if h and not h.isdigit():
        raise IdentityFormatError("invalid BCD")
    return h


def utf8(s: str) -> bytes:
    s = unicodedata.normalize("NFC", s)
    if any(unicodedata.category(c) == "Cc" for c in s):
        raise IdentityFormatError("control characters not allowed")
    return s.encode("utf-8")


def lv_join(values: List[bytes]) -> bytes:
    while values and not values[-1]:  # omit trailing empty fields
        values = values[:-1]
    out = bytearray()
    for v in values:
        if len(v) > 255:
            raise IdentityFormatError("field longer than 255 bytes")
        out.append(len(v))
        out += v
    return bytes(out)


def lv_split(data: bytes) -> List[bytes]:
    data = bytes(data)
    out, i = [], 0
    while i < len(data):
        n = data[i]
        if i + 1 + n > len(data):
            raise IdentityFormatError("truncated field")
        out.append(data[i + 1:i + 1 + n])
        i += 1 + n
    return out


def a2(s: str, upper: bool) -> bytes:
    if not s:
        return b""
    s = s.upper() if upper else s.lower()
    if not re.fullmatch(r"[A-Za-z]{2}", s):
        raise IdentityFormatError("2 ASCII letters expected")
    return s.encode("ascii")


def _text(raw: bytes, encoding: str = "utf-8") -> str:
    try:
        return raw.decode(encoding)
    except UnicodeDecodeError as exc:
        raise IdentityFormatError(f"text field is not valid {encoding}") from exc


# --- data model --------------------------------------------------------------

@dataclass
class Identity:
    # header
    label: str = ""
    email: str = ""
    given_name: str = ""
    family_name: str = ""
    # secret, in storage order
    tel_country_code: str = ""  # digits, e.g. "32"
    tel_national: str = ""  # national significant number, no trunk prefix
    address_line1: str = ""
    postal_code: str = ""
    city: str = ""  # address-level2
    country: str = ""  # ISO 3166-1 alpha-2
    sex: str = ""  # "", M, F, X
    honorific_prefix: str = ""  # key of HONORIFIC
    family_first: bool = False
    no_space: bool = False
    bday_year: int = 0  # 0 = unknown
    bday_month: int = 0
    bday_day: int = 0
    language: str = ""  # ISO 639-1
    address_line2: str = ""
    additional_name: str = ""
    organization: str = ""
    organization_title: str = ""
    region: str = ""  # address-level1
    url: str = ""
    tel_extension: str = ""


def _tel(cc: str, national: str) -> bytes:
    if not cc and not national:
        return b""
    if not (1 <= len(cc) <= 3) or len(cc) + len(national) > 15:
        raise IdentityFormatError("country code 1-3 digits, total <= 15 digits (E.164)")
    return encode_digits(str(len(cc)) + cc + national)


def _flags(i: Identity) -> bytes:
    flags = SEX[i.sex] | (HONORIFIC[i.honorific_prefix] << 2)
    flags |= FLAG_FAMILY_FIRST if i.family_first else 0
    flags |= FLAG_NO_SPACE if i.no_space else 0
    return bytes([flags]) if flags else b""


def _bday_lang(i: Identity) -> bytes:
    bday = b""
    if i.bday_year or i.bday_month or i.bday_day:
        if not (0 <= i.bday_year <= 9999 and 0 <= i.bday_month <= 12 and 0 <= i.bday_day <= 31):
            raise IdentityFormatError("invalid birthday")
        bday = encode_digits(f"{i.bday_year:04d}{i.bday_month:02d}{i.bday_day:02d}")
    lang = a2(i.language, upper=False)
    if lang and not bday:
        bday = b"\x00\x00\x00\x00"
    return bday + lang


def encode_header(i: Identity) -> bytes:
    if not i.label:
        raise IdentityFormatError("profile label is required")
    h = lv_join([utf8(i.label), utf8(i.email), utf8(i.given_name), utf8(i.family_name), _flags(i)])
    if len(h) > LABEL_MAX:
        raise IdentityFormatError(f"label header is {len(h)} bytes, max {LABEL_MAX}")
    return h


def encode_secret(i: Identity) -> bytes:
    return lv_join([
        _tel(i.tel_country_code, i.tel_national),
        utf8(i.address_line1),
        utf8(i.postal_code),
        utf8(i.city),
        a2(i.country, upper=True),
        _bday_lang(i),
        utf8(i.address_line2),
        utf8(i.additional_name),
        utf8(i.organization),
        utf8(i.organization_title),
        utf8(i.region),
        utf8(i.url),
        encode_digits(i.tel_extension),
    ])


def decode_header(header: bytes) -> Identity:
    """The label header alone: listing, and the attributes of HEADER_ATTRIBUTES."""
    i = Identity()
    h = lv_split(header)[:5] + [b""] * 5  # ignore unknown trailing fields
    i.label, i.email, i.given_name, i.family_name = (_text(x) for x in h[:4])
    if h[4]:
        flags = h[4][0]
        i.sex = {v: k for k, v in SEX.items()}[flags & 0x03]
        i.honorific_prefix = {v: k for k, v in HONORIFIC.items()}[(flags >> 2) & 0x07]
        i.family_first = bool(flags & FLAG_FAMILY_FIRST)
        i.no_space = bool(flags & FLAG_NO_SPACE)
    return i


def decode(header: bytes, secret: bytes) -> Identity:
    i = decode_header(header)
    f = lv_split(secret)[:13] + [b""] * 13

    def s(k):
        return _text(f[k])

    if f[0]:
        d = decode_digits(f[0])
        n = int(d[0])
        i.tel_country_code, i.tel_national = d[1:1 + n], d[1 + n:]
    i.address_line1, i.postal_code, i.city = s(1), s(2), s(3)
    i.country = _text(f[4], "ascii")
    p = f[5]
    if len(p) >= 4:
        d = decode_digits(p[0:4])
        i.bday_year, i.bday_month, i.bday_day = int(d[:4]), int(d[4:6]), int(d[6:8])
    if len(p) >= 6:
        i.language = _text(p[4:6], "ascii")
    i.address_line2, i.additional_name = s(6), s(7)
    i.organization, i.organization_title = s(8), s(9)
    i.region, i.url = s(10), s(11)
    i.tel_extension = decode_digits(f[12])
    return i


# --- derivation to autocomplete attributes -----------------------------------

def autocomplete(i: Identity) -> Dict[str, str]:
    """The 27 served attributes. `country-name` is the ISO code: the extension names it in the
    page's language."""
    sep = "" if i.no_space else " "
    parts = [i.family_name, i.given_name, i.additional_name] if i.family_first \
        else [i.given_name, i.additional_name, i.family_name]
    return {
        "name": sep.join(p for p in parts if p),
        "honorific-prefix": i.honorific_prefix,
        "given-name": i.given_name,
        "additional-name": i.additional_name,
        "family-name": i.family_name,
        "email": i.email,
        "tel": f"+{i.tel_country_code}{i.tel_national}" if i.tel_country_code else "",
        "tel-country-code": f"+{i.tel_country_code}" if i.tel_country_code else "",
        "tel-national": i.tel_national,
        "tel-extension": i.tel_extension,
        "url": i.url,
        "street-address": "\n".join(x for x in (i.address_line1, i.address_line2) if x),
        "address-line1": i.address_line1,
        "address-line2": i.address_line2,
        "address-level1": i.region,
        "address-level2": i.city,
        "postal-code": i.postal_code,
        "country": i.country,
        "country-name": i.country,
        "organization": i.organization,
        "organization-title": i.organization_title,
        "bday": (f"{i.bday_year:04d}-{i.bday_month:02d}-{i.bday_day:02d}"
                 if i.bday_year and i.bday_month and i.bday_day else ""),
        "bday-day": str(i.bday_day) if i.bday_day else "",
        "bday-month": str(i.bday_month) if i.bday_month else "",
        "bday-year": str(i.bday_year) if i.bday_year else "",
        "sex": i.sex,
        "language": i.language,
    }


def header_attributes(i: Identity) -> Dict[str, str]:
    """Attributes known from the header (`name` without the additional name, which is in the secret)."""
    attributes = autocomplete(Identity(**{**vars(i), "additional_name": ""}))
    return {k: attributes[k] for k in HEADER_ATTRIBUTES}


def title(i: Identity) -> str:
    """Name in the list of identities: the profile label, else the name, else the email."""
    return i.label or autocomplete(i)["name"] or i.email or "Identity"
