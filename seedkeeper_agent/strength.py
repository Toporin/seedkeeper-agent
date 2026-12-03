"""Password strength shown in the password generator.

A generated password is rated by the entropy of its generation
(derivation.generated_entropy()), from its type, character sets and length; changes made
by the user are not rated.
"""

import math
from typing import Tuple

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
