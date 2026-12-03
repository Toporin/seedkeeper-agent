"""Password strength shown in the password generator: bits of entropy and a rating."""

import math
from typing import Optional, Tuple

ZXCVBN_MAX_LENGTH = 72  # zxcvbn refuses longer passwords

RATINGS = (  # (below this many bits, name, colour)
    (40, "poor", "#c62828"),
    (75, "weak", "#ef6c00"),
    (100, "good", "#7cb342"),
    (math.inf, "excellent", "#1b5e20"),
)


def rating(bits: float) -> Tuple[str, str]:
    """(name, colour): poor below 40 bits, weak below 75, good below 100, else excellent."""
    for limit, name, colour in RATINGS:
        if bits < limit:
            return name, colour
    raise AssertionError("unreachable")


def estimate_entropy(password: str) -> Optional[float]:
    """Bits of entropy of a password typed or edited by the user, estimated by zxcvbn (on
    its first 72 characters: more characters can only add guesses). None if zxcvbn is not
    installed. zxcvbn underestimates random strings, so a generated password that was not
    changed is rated with derivation.generated_entropy() instead."""
    if not password:
        return 0.0
    try:
        from zxcvbn import zxcvbn
    except ImportError:
        return None
    return zxcvbn(password[:ZXCVBN_MAX_LENGTH])["guesses_log10"] * math.log2(10)
