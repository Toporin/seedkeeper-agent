"""Credit card secrets (type 0xC2, subtype 0x00).

Both the header label and the secret data are a list of size-prefixed fields,
[size(1) | bytes]; trailing empty fields may be left out.

Header label (127 bytes at most), read at unlock without exporting anything:
    descriptor | name | first_digits | last_digits
Secret data, exported only when a card is filled:
    number | exp (MMYY) | csc | given_name | additional_name | family_name

Text fields are UTF-8. Digit fields (first_digits, last_digits, number, exp, csc)
are packed BCD, two digits per byte, with an F nibble after an odd number of digits:
"123" -> 12 3F.
"""

from dataclasses import dataclass, fields
from typing import List

from .constants import MAX_LABEL_BYTES

CREDIT_CARD_SUBTYPE = 0x00


class CreditCardFormatError(ValueError):
    pass


def encode_digits(digits: str) -> bytes:
    if digits and not (digits.isascii() and digits.isdigit()):
        raise CreditCardFormatError("digits only")
    if len(digits) % 2:
        digits += "f"
    return bytes.fromhex(digits)


def decode_digits(raw: bytes) -> str:
    text = raw.hex()
    if text.endswith("f"):
        text = text[:-1]
    if text and not text.isdigit():
        raise CreditCardFormatError("not packed BCD digits")
    return text


def _pack(values: List[bytes]) -> bytes:
    while values and not values[-1]:
        values = values[:-1]  # trailing empty fields may be omitted
    out = b""
    for value in values:
        if len(value) > 255:
            raise CreditCardFormatError("field longer than 255 bytes")
        out += bytes([len(value)]) + value
    return out


def _unpack(raw: bytes, count: int) -> List[bytes]:
    values, offset = [], 0
    while offset < len(raw):
        size = raw[offset]
        offset += 1
        if offset + size > len(raw) or len(values) == count:
            raise CreditCardFormatError("malformed credit card fields")
        values.append(raw[offset:offset + size])
        offset += size
    return values + [b""] * (count - len(values))


def _text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CreditCardFormatError("text field is not valid UTF-8") from exc


@dataclass
class CreditCardLabel:
    descriptor: str = ""
    name: str = ""  # cardholder name, as embossed on the card
    first_digits: str = ""
    last_digits: str = ""

    def encode(self) -> bytes:
        label = _pack([self.descriptor.encode("utf-8"), self.name.encode("utf-8"),
                       encode_digits(self.first_digits), encode_digits(self.last_digits)])
        if len(label) > MAX_LABEL_BYTES:
            raise CreditCardFormatError(f"label longer than {MAX_LABEL_BYTES} bytes")
        return label

    @classmethod
    def decode(cls, raw: bytes) -> "CreditCardLabel":
        descriptor, name, first, last = _unpack(bytes(raw), 4)
        return cls(_text(descriptor), _text(name), decode_digits(first), decode_digits(last))

    def masked_number(self) -> str:
        """e.g. "0123 **** **** 4567"; a missing part is masked too; empty without digits."""
        if not (self.first_digits or self.last_digits):
            return ""
        return f"{self.first_digits or '****'} **** **** {self.last_digits or '****'}"

    def title(self) -> str:
        """e.g. "John Doe - 0123 **** **** 4567"."""
        digits = " **** **** ".join(d for d in (self.first_digits, self.last_digits) if d)
        return " - ".join(p for p in (self.name or self.descriptor, digits) if p) or "Credit card"


@dataclass
class CreditCardData:
    number: str = ""
    exp: str = ""  # MMYY
    csc: str = ""
    given_name: str = ""
    additional_name: str = ""
    family_name: str = ""

    _DIGITS = ("number", "exp", "csc")

    def encode(self) -> bytes:
        return _pack([encode_digits(getattr(self, f.name)) if f.name in self._DIGITS
                      else getattr(self, f.name).encode("utf-8") for f in fields(self)])

    @classmethod
    def decode(cls, raw: bytes) -> "CreditCardData":
        names = [f.name for f in fields(cls)]
        values = _unpack(bytes(raw), len(names))
        return cls(**{n: decode_digits(v) if n in cls._DIGITS else _text(v) for n, v in zip(names, values)})
