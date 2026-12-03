import hashlib
import string

import pytest

from seedkeeper_agent import derivation as d
from seedkeeper_agent.card import MockCard
from seedkeeper_agent.constants import EXPORT_ALLOWED, EXPORT_SECURE_ONLY
from seedkeeper_agent.card import CardError


def test_salt_layout():
    salt = d.build_salt("example.com", "alice", 3)
    assert len(salt) == 80 <= d.MAX_SALT_BYTES
    assert salt[:8] == b"pwgen-v1"
    assert salt[8:40] == hashlib.sha256(b"example.com").digest()
    assert salt[40:72] == hashlib.sha256(b"alice").digest()
    assert salt[72:] == (3).to_bytes(8, "big")
    assert d.build_salt("example.com", "", 0)[40:72] == hashlib.sha256(b"").digest()
    with pytest.raises(ValueError):
        d.build_salt("example.com", "alice", 2 ** 64)


def test_password_rendering_matches_lesspass():
    # LessPass v2 test vector: its entropy is PBKDF2 over site + login + hex(counter);
    # the rendering of that entropy must give LessPass's password.
    entropy = hashlib.pbkdf2_hmac("sha256", b"password", b"example.orgcontact@example.org1", 100000, 32)
    assert d.render_password(entropy, 15, 16) == "WHLpUL)e00[iHR+w"


@pytest.mark.parametrize("mask", range(1, 16))
@pytest.mark.parametrize("length", [4, 16, 64])
def test_every_enabled_set_appears(mask, length):
    raw = hashlib.sha512(f"{mask}-{length}".encode()).digest()
    password = d.render(raw, mask, length)
    assert len(password) == length
    sets = d.enabled_sets(mask)
    assert all(any(c in chars for c in password) for chars in sets)
    assert all(any(c in chars for chars in sets) for c in password)


def test_symbols_are_ascii_punctuation():
    assert dict(d.CHARSETS)[d.SYMBOLS] == string.punctuation == "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"


def test_length_equal_to_number_of_sets():
    password = d.render(bytes(range(64)), 15, 4)
    assert sorted(set(map(lambda c: next(b for b, s in d.CHARSETS if c in s), password))) == [1, 2, 4, 8]


def test_bip39():
    assert d.render(bytes(64), 0, 12) == " ".join(["abandon"] * 11 + ["about"])
    raw = bytes(range(64))
    assert len(d.render(raw, 0, 18).split()) == 18
    words24 = d.render(raw, 0, 24).split()
    assert len(words24) == 24
    # only the first 32 bytes are used
    assert d.render(raw[:32] + bytes(32), 0, 24).split() == words24


@pytest.mark.parametrize("ptype,length", [(0, 13), (0, 16), (15, 3), (15, 65), (16, 16), (-1, 16)])
def test_invalid_params(ptype, length):
    with pytest.raises(ValueError):
        d.validate_params("example.com", "alice", 0, ptype, length)


def test_invalid_counter_and_domain():
    with pytest.raises(ValueError):
        d.validate_params("example.com", "alice", -1, 15, 16)
    with pytest.raises(ValueError):
        d.validate_params("", "alice", 0, 15, 16)
    with pytest.raises(ValueError):
        d.validate_params("example.com", "alice", True, 15, 16)


def test_mock_card_derives_like_the_applet():
    card = MockCard(pin="1234")
    card.verify_pin("1234")
    sid, fingerprint = card.generate_master_password("label", bytes(64), 64, EXPORT_ALLOWED)
    header, data = card._secrets[sid]
    assert header.type == 0x91 and len(data) == 65 and data[0] == 64
    assert fingerprint == hashlib.sha256(data).hexdigest()[:8]
    salt = d.build_salt("example.com", "alice", 0)
    assert card.derive_master_password(sid, salt) == d.hmac_derive(data[1:], salt)

    secure_only, _ = card.generate_master_password("other", b"", 64, EXPORT_SECURE_ONLY)
    with pytest.raises(CardError):
        card.derive_master_password(secure_only, salt)


def test_random_password():
    seen = {d.random_password(15, 20) for _ in range(50)}
    assert len(seen) == 50
    for password in seen:
        assert len(password) == 20
        assert all(any(c in chars for c in password) for chars in d.enabled_sets(15))
    assert set(d.random_password(4, 64)) <= set(string.digits)
    assert len(d.random_password(0, 24).split()) == 24
    with pytest.raises(ValueError):
        d.random_password(15, 3)


def test_generated_entropy():
    import math
    assert d.generated_entropy(0, 12) == 128 and d.generated_entropy(0, 24) == 256
    assert d.generated_entropy(4, 10) == pytest.approx(10 * math.log2(10))
    # 16 characters from all sets: 12 from 94, then one of each set (26, 26, 10, 32)
    assert d.generated_entropy(15, 16) == pytest.approx(12 * math.log2(94) + math.log2(26 * 26 * 10 * 32))
    assert d.generated_entropy(15, 64) < 512  # the 64 random bytes are enough


def test_strength_rating():
    from seedkeeper_agent.strength import estimate_entropy, rating
    assert [rating(b)[0] for b in (0, 39.9, 40, 74.9, 75, 99.9, 100, 500)] == \
        ["poor", "poor", "weak", "weak", "good", "good", "excellent", "excellent"]
    pytest.importorskip("zxcvbn")
    assert estimate_entropy("") == 0
    assert estimate_entropy("password123") < 40
    assert estimate_entropy("x" * 200) is not None  # longer than zxcvbn accepts
