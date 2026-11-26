import pytest

from seedkeeper_agent.constants import MAX_LABEL_BYTES
from seedkeeper_agent.secret_format import (PasswordSecret, SecretFormatError, build_label,
                                            decode_password_secret, encode_password_secret, parse_label)


def test_roundtrip():
    secret = PasswordSecret("pässword", "alice", "https://github.com https://gist.github.com")
    data = encode_password_secret(secret)
    assert data[0] == len("pässword".encode())
    assert decode_password_secret(data) == secret
    assert decode_password_secret(data).urls == ["https://github.com", "https://gist.github.com"]


def test_decode_password_only_as_written_by_other_tools():
    # Satochip-Utils omits empty optional fields
    assert decode_password_secret(b"\x03abc") == PasswordSecret("abc", "", "")


def test_decode_rejects_truncated():
    with pytest.raises(SecretFormatError):
        decode_password_secret(b"\x05ab")


def test_field_limit():
    with pytest.raises(SecretFormatError):
        encode_password_secret(PasswordSecret("x" * 256))
    with pytest.raises(SecretFormatError):
        encode_password_secret(PasswordSecret(""))


def test_label_roundtrip_and_truncation():
    label = build_label("github.com", "alice")
    assert label == "sk:github.com|alice"
    info = parse_label(label)
    assert (info.host, info.login_hint, info.exact_host) == ("github.com", "alice", False)

    long_label = build_label("example.com", "é" * 200)
    assert len(long_label.encode()) <= MAX_LABEL_BYTES
    assert parse_label(long_label).login_hint.startswith("é")


def test_exact_host_label():
    info = parse_label(build_label("bank.example", "bob", exact_host=True))
    assert info.exact_host and info.host == "bank.example"


@pytest.mark.parametrize("label", ["My bitcoin seed", "sk:", "sk:|bob", "sk:bad host|x", "sk:a/b|x"])
def test_foreign_or_invalid_labels(label):
    assert parse_label(label) is None
