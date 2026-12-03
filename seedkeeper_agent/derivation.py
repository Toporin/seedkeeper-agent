"""Passwords derived from a master password stored on the card (type 0x91).

The card computes HMAC-SHA512 over the master password with a salt as the HMAC key
(applet INS 0xAF, pysatochip seedkeeper_derive_master_password) and signs the 64-byte
result with its authentikey. Everything here is pure computation on that result:

- build_salt(): "pwgen-v1" | SHA-256(domain) | SHA-256(login) | counter (8 bytes, big endian)
- render(): the 64 bytes as a password string (LessPass rendering) or a BIP39 mnemonic.

The same master password, domain, login, counter, type and length always give the same
password. See specification-password-derivation.md.
"""

import hashlib
import string
from dataclasses import dataclass

SALT_VERSION = b"pwgen-v1"
STORE_KEY_SALT = b"data-store-v1"  # AES-256-GCM key of the local store (derived_store.py)
SYNC_KEY_SALT = b"data-sync-v1"  # Nostr private key (nostr_sync.py)
MAX_SALT_BYTES = 128  # applet: the HMAC key may not exceed the SHA-512 block size
DERIVED_SIZE = 64
MAX_COUNTER = 2 ** 64 - 1

# Password type: 0 is a BIP39 mnemonic, 1-15 a mask of the character sets below.
TYPE_BIP39 = 0
LOWERCASE, UPPERCASE, DIGITS, SYMBOLS = 0x1, 0x2, 0x4, 0x8
CHARSETS = (
    (LOWERCASE, string.ascii_lowercase),
    (UPPERCASE, string.ascii_uppercase),
    (DIGITS, string.digits),
    (SYMBOLS, string.punctuation),  # !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
)
DEFAULT_TYPE = LOWERCASE | UPPERCASE | DIGITS | SYMBOLS  # 15

MIN_PASSWORD_LENGTH = 4
MAX_PASSWORD_LENGTH = 64
DEFAULT_PASSWORD_LENGTH = 16
BIP39_WORDS = {12: 16, 18: 24, 24: 32}  # words -> bytes of entropy
DEFAULT_BIP39_WORDS = 12


def default_length(ptype: int) -> int:
    return DEFAULT_BIP39_WORDS if ptype == TYPE_BIP39 else DEFAULT_PASSWORD_LENGTH


SET_NAMES = {LOWERCASE: "a-z", UPPERCASE: "A-Z", DIGITS: "0-9", SYMBOLS: "symbols"}


def describe_type(ptype: int) -> str:
    """'BIP39 mnemonic', or the enabled character sets, e.g. 'a-z A-Z 0-9 symbols'."""
    if ptype == TYPE_BIP39:
        return "BIP39 mnemonic"
    return " ".join(name for bit, name in SET_NAMES.items() if ptype & bit)


def describe_length(ptype: int, length: int) -> str:
    return f"{length} words" if ptype == TYPE_BIP39 else f"{length} characters"


@dataclass(frozen=True)
class DerivationParams:
    """What, with the master password, determines one derived password."""
    domain: str
    login: str
    counter: int = 0
    ptype: int = DEFAULT_TYPE
    length: int = DEFAULT_PASSWORD_LENGTH

    def validate(self) -> None:
        validate_params(self.domain, self.login, self.counter, self.ptype, self.length)


def validate_params(domain: str, login: str, counter: int, ptype: int, length: int) -> None:
    if not isinstance(domain, str) or not domain:
        raise ValueError("domain is empty")
    if not isinstance(login, str):
        raise ValueError("login must be a string")
    if not isinstance(counter, int) or isinstance(counter, bool) or not 0 <= counter <= MAX_COUNTER:
        raise ValueError("counter must be an integer between 0 and 2^64-1")
    if not isinstance(ptype, int) or isinstance(ptype, bool) or not 0 <= ptype <= 15:
        raise ValueError("type must be an integer between 0 and 15")
    if not isinstance(length, int) or isinstance(length, bool):
        raise ValueError("length must be an integer")
    if ptype == TYPE_BIP39:
        if length not in BIP39_WORDS:
            raise ValueError("a BIP39 mnemonic has 12, 18 or 24 words")
    elif not MIN_PASSWORD_LENGTH <= length <= MAX_PASSWORD_LENGTH:
        raise ValueError(f"length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}")


def build_salt(domain: str, login: str, counter: int) -> bytes:
    """80 bytes: version, SHA-256 of the UTF-8 domain and login, counter (unsigned, big endian)."""
    if not 0 <= counter <= MAX_COUNTER:
        raise ValueError("counter out of range")
    return (SALT_VERSION + hashlib.sha256(domain.encode("utf-8")).digest()
            + hashlib.sha256(login.encode("utf-8")).digest() + counter.to_bytes(8, "big"))


def enabled_sets(mask: int):
    return [chars for bit, chars in CHARSETS if mask & bit]


def render_password(derived: bytes, mask: int, length: int) -> str:
    """LessPass rendering (renderPassword): the bytes, read as one big-endian integer, are
    consumed by repeated divmod. length - n characters from the joined sets, then one
    character of each of the n enabled sets, each inserted at a position also drawn from
    the integer, so every enabled set appears at least once."""
    sets = enabled_sets(mask)
    if not sets:
        raise ValueError("no character set enabled")
    if length < len(sets):
        raise ValueError("password shorter than the number of character sets")
    charset = "".join(sets)
    entropy = int.from_bytes(derived, "big")
    password = ""
    for _ in range(length - len(sets)):
        entropy, r = divmod(entropy, len(charset))
        password += charset[r]
    extra = ""
    for chars in sets:
        entropy, r = divmod(entropy, len(chars))
        extra += chars[r]
    for char in extra:
        # LessPass divides by len(password), which is 0 when length equals the number of
        # sets: the first character then simply goes at position 0.
        if password:
            entropy, r = divmod(entropy, len(password))
        else:
            r = 0
        password = password[:r] + char + password[r:]
    return password


def render_bip39(derived: bytes, words: int) -> str:
    """BIP39 mnemonic (English) of the first 16, 24 or 32 bytes."""
    from mnemonic import Mnemonic
    size = BIP39_WORDS.get(words)
    if size is None:
        raise ValueError("a BIP39 mnemonic has 12, 18 or 24 words")
    return Mnemonic("english").to_mnemonic(bytes(derived[:size]))


def render(derived: bytes, ptype: int, length: int) -> str:
    if len(derived) != DERIVED_SIZE:
        raise ValueError(f"expected {DERIVED_SIZE} derived bytes, got {len(derived)}")
    if ptype == TYPE_BIP39:
        return render_bip39(derived, length)
    return render_password(derived, ptype, length)


def random_password(ptype: int, length: int) -> str:
    """A random password (stored on the card, not derived): 64 bytes from the operating
    system's CSPRNG, rendered like a derived password (render())."""
    import secrets
    validate_params("random", "", 0, ptype, length)
    return render(secrets.token_bytes(DERIVED_SIZE), ptype, length)


def generated_entropy(ptype: int, length: int) -> float:
    """Bits of entropy of a password made by render() from uniform random bytes. For a
    password string, a conservative count: length - n characters from the joined sets and
    one from each of the n sets, ignoring the random positions of the latter. 64 bytes are
    always enough: at most 64 * log2(94) = 420 bits are used."""
    import math
    if ptype == TYPE_BIP39:
        return BIP39_WORDS[length] * 8.0
    sets = enabled_sets(ptype)
    return (length - len(sets)) * math.log2(sum(len(c) for c in sets)) + sum(math.log2(len(c)) for c in sets)


def hmac_derive(master_password: bytes, salt: bytes) -> bytes:
    """What the card computes (HmacSha512 with the salt as key, the master password as
    message). Used by the mock card and in tests only."""
    import hmac
    return hmac.new(salt, master_password, hashlib.sha512).digest()
