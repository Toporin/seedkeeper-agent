import pytest

from seedkeeper_agent.card import SecretHeader
from seedkeeper_agent.constants import SECRET_TYPE_PASSWORD
from seedkeeper_agent.secret_format import (SUBTYPE_LABEL_WITH_META, LabelMeta, SecretFormatError, decode_label,
                                            decode_password, encode_label, encode_password)


def test_password_roundtrip():
    data = encode_password("pässword")
    assert data == bytes([len("pässword".encode())]) + "pässword".encode()
    assert decode_password(data) == "pässword"


@pytest.mark.parametrize("data", [b"", b"\x00", b"\x05ab", b"\x02\xff\xfe"])
def test_decode_password_rejects_malformed(data):
    with pytest.raises(SecretFormatError):
        decode_password(data)


def test_password_limits():
    with pytest.raises(SecretFormatError):
        encode_password("")
    with pytest.raises(SecretFormatError):
        encode_password("x" * 256)


def test_label_wire_format():
    label = encode_label(LabelMeta(descriptor="", login="alice", url="accounts.google.com"))
    assert label == b"\x00" + b"\x05alice" + b"\x13accounts.google.com"
    assert decode_label(label) == LabelMeta("", "alice", "accounts.google.com")


def test_label_limits():
    with pytest.raises(SecretFormatError):
        encode_label(LabelMeta())  # all fields empty
    encode_label(LabelMeta(login="a" * 60, url="b" * 64))  # 3 + 124 = 127 bytes: fits
    with pytest.raises(SecretFormatError):
        encode_label(LabelMeta(login="a" * 61, url="b" * 64))  # 128 bytes


@pytest.mark.parametrize("label", [b"", b"\x00\x00", b"\x00\x00\x05abc", b"\x00\x00\x01a!"])
def test_decode_label_rejects_malformed(label):
    with pytest.raises(SecretFormatError):
        decode_label(label)


def test_header_meta_only_for_password_subtype_1():
    label = encode_label(LabelMeta(login="bob", url="example.org"))
    assert SecretHeader(1, SECRET_TYPE_PASSWORD, SUBTYPE_LABEL_WITH_META, label, "00", 1).meta.login == "bob"
    assert SecretHeader(1, SECRET_TYPE_PASSWORD, 0x00, label, "00", 1).meta is None  # deprecated format
    assert SecretHeader(1, 0x10, SUBTYPE_LABEL_WITH_META, label, "00", 1).meta is None  # not a password
    assert SecretHeader(1, SECRET_TYPE_PASSWORD, SUBTYPE_LABEL_WITH_META, b"plain label", "00", 1).meta is None
