import pytest

from seedkeeper_agent.constants import SECRET_TYPE_IDENTITY, ErrorCode
from seedkeeper_agent.identity import (Identity, IdentityFormatError, autocomplete, decode, decode_digits,
                                       decode_header, encode_digits, encode_header, encode_secret,
                                       header_attributes, title, utf8)
from seedkeeper_agent.session import AgentError

# Worked example of the specification
BELGIAN = Identity(label="Personal", email="jp.dupont@example.be", given_name="Jean-Pierre", family_name="Dupont",
                   tel_country_code="32", tel_national="470123456", address_line1="Rue de la Loi 16",
                   postal_code="1000", city="Bruxelles", country="BE", sex="M", honorific_prefix="Mr",
                   bday_year=1985, bday_month=3, bday_day=14, language="fr")
BELGIAN_LABEL = bytes.fromhex("08506572736f6e616c146a702e6475706f6e74406578616d706c652e62650b4a65616e2d5069"
                              "65727265064475706f6e740105")
BELGIAN_SECRET = bytes.fromhex("06232470123456105275652064652"
                               "06c61204c6f6920313604313030300942727578656c6c6573024245061985031466 72")


def add_identity(card, i=BELGIAN, subtype=0x00):
    sid, _ = card.import_secret(SECRET_TYPE_IDENTITY, subtype, encode_header(i), encode_secret(i))
    return sid


def unlock_again(session):
    session.lock("test")
    session.unlock_with_pin("1234")


# ------------------------------------------------- format (reference tests)

def test_worked_example():
    assert encode_header(BELGIAN) == BELGIAN_LABEL and len(BELGIAN_LABEL) == 51
    assert encode_secret(BELGIAN) == BELGIAN_SECRET and len(BELGIAN_SECRET) == 49
    assert decode(BELGIAN_LABEL, BELGIAN_SECRET) == BELGIAN


def test_digits():
    assert encode_digits("0123") == b"\x01\x23"
    assert encode_digits("123") == b"\x12\x3f"
    assert decode_digits(b"\x12\x3f") == "123"
    assert encode_digits("") == b""


def test_empty_identity_is_empty():
    assert encode_secret(Identity()) == b""
    with pytest.raises(ValueError):
        encode_header(Identity())


def test_trailing_omission_and_middle_empty():
    i = Identity(label="L", given_name="A", city="X")
    s = encode_secret(i)
    assert s == b"\x00\x00\x00\x01X"
    assert encode_header(i) == b"\x01L\x00\x01A"
    assert decode(encode_header(i), s) == i


def test_full_roundtrip_and_unknown_fields_ignored():
    i = Identity(label="Work", email="a@b.c", given_name="Zoë", family_name="Nagy",
                 tel_country_code="1", tel_national="6175551234", address_line1="1 Main St",
                 postal_code="02139", city="Cambridge", country="us", sex="F",
                 honorific_prefix="Dr", family_first=True, bday_year=0, bday_month=12,
                 bday_day=24, language="EN", address_line2="Apt 2", additional_name="K",
                 organization="ACME", organization_title="CTO", region="MA",
                 url="https://acme.example", tel_extension="204")
    h, s = encode_header(i), encode_secret(i)
    d = decode(h, s + b"\x02zz")  # extra unknown field
    assert d.country == "US" and d.language == "en"
    d.country, d.language = i.country, i.language
    assert d == i
    a = autocomplete(decode(h, s))
    assert a["name"] == "Nagy Zoë K"
    assert a["bday"] == "" and a["bday-month"] == "12"
    assert a["tel"] == "+16175551234"
    assert len(a) == 27


def test_language_without_bday():
    i = Identity(language="nl")
    p = encode_secret(i)
    assert decode(b"", p).language == "nl" and decode(b"", p).bday_year == 0
    assert p == b"\x00\x00\x00\x00\x00\x06\x00\x00\x00\x00nl"


def test_flags_in_header():
    i = Identity(label="L", sex="F", honorific_prefix="Mrs", family_first=True)
    assert encode_header(i) == b"\x01L\x00\x00\x00\x01" + bytes([0x02 | 0x08 | 0x20])
    assert encode_secret(i) == b""
    assert decode(encode_header(i), b"") == i


def test_header_limit():
    with pytest.raises(ValueError):
        encode_header(Identity(label="x" * 20, email="y" * 60, given_name="z" * 20, family_name="w" * 24))
    encode_header(Identity(label="x" * 20, email="y" * 60, given_name="z" * 20, family_name="w" * 23))
    with pytest.raises(ValueError):  # flags field adds 2 bytes
        encode_header(Identity(label="x" * 20, email="y" * 60, given_name="z" * 20, family_name="w" * 23, sex="M"))


def test_nfc():
    assert utf8("é") == "é".encode()


@pytest.mark.parametrize("label", [b"\x05abc", b"\x02\xff\xfe"])
def test_malformed_header(label):
    with pytest.raises(IdentityFormatError):
        decode_header(label)


def test_header_attributes_and_title():
    i = Identity(label="Work", given_name="Wei", family_name="Wang", family_first=True, no_space=True,
                 additional_name="X", sex="M", honorific_prefix="Dr", email="w@example.cn")
    assert header_attributes(decode_header(encode_header(i))) == {
        "name": "WangWei", "given-name": "Wei", "family-name": "Wang", "honorific-prefix": "Dr",
        "email": "w@example.cn", "sex": "M"}
    assert title(i) == "Work"
    assert title(Identity(email="a@b.c")) == "a@b.c"


# ----------------------------------------------------------------- session

def test_listed_without_export(unlocked, card):
    sid = add_identity(card)
    add_identity(card, subtype=0x01)  # unknown subtype: ignored
    card.import_secret(SECRET_TYPE_IDENTITY, 0x00, b"\x09bad", b"")  # malformed label: ignored
    unlock_again(unlocked)
    before = card.export_count
    assert [(i.sid, i.header.label) for i in unlocked.list_identities()] == [(sid, "Personal")]
    assert card.export_count == before


def test_get_identity_asks_once_per_site(unlocked, card, ui):
    sid = add_identity(card)
    unlock_again(unlocked)
    assert unlocked.get_identity(sid, "https://shop.example/", None, "Browser") == BELGIAN
    assert ui.confirmations[-1][0] == "Allow identity fill?"
    assert "the identity 'Personal' for shop.example" in ui.confirmations[-1][1]
    count = len(ui.confirmations)
    unlocked.get_identity(sid, "https://shop.example/account", None, "Browser")
    assert len(ui.confirmations) == count


def test_identity_http_warns_and_tamper_refused(unlocked, card, ui):
    sid = add_identity(card)
    unlock_again(unlocked)
    unlocked.get_identity(sid, "http://shop.example/", None, "Browser")
    assert ui.confirmations[-1][2] is True
    card.relabel(sid, encode_header(Identity(label="Other")))
    with pytest.raises(AgentError) as exc:
        unlocked.get_identity(sid, "https://shop.example/", None, "Browser")
    assert "changed" in exc.value.message


# ---------------------------------------------------------------- protocol

def test_protocol(ext, unlocked, card):
    sid = add_identity(card)
    unlock_again(unlocked)
    ext.associate()
    reply = ext.request("get-identities", keys=ext.keys())
    assert reply["count"] == "1"
    assert reply["identities"] == [{"uuid": str(sid), "title": "Personal", "label": "Personal", "attributes": {
        "name": "Jean-Pierre Dupont", "given-name": "Jean-Pierre", "family-name": "Dupont",
        "honorific-prefix": "Mr", "email": "jp.dupont@example.be", "sex": "M"}}]
    reply = ext.request("get-identity", uuid=str(sid), url="https://shop.example/", keys=ext.keys())
    attributes = reply["attributes"]
    assert attributes["street-address"] == "Rue de la Loi 16"
    assert (attributes["tel"], attributes["tel-country-code"], attributes["tel-national"]) == \
        ("+32470123456", "+32", "470123456")
    assert (attributes["bday"], attributes["bday-month"], attributes["language"]) == ("1985-03-14", "3", "fr")


def test_protocol_requires_association(ext, unlocked, card):
    sid = add_identity(card)
    unlock_again(unlocked)
    assert ext.request("get-identities", keys=[])["errorCode"] == ErrorCode.ASSOCIATION_FAILED
    reply = ext.request("get-identity", uuid=str(sid), url="https://shop.example/", keys=[])
    assert reply["errorCode"] == ErrorCode.ASSOCIATION_FAILED


def test_list_stored_identities(unlocked, card, ui):
    from seedkeeper_agent.ui import StoredIdentity
    add_identity(card)
    # added by another program after unlock (the middle name is in the secret: not listed),
    # an unknown subtype and an unreadable label
    add_identity(card, Identity(label="Work", email="jp@company.be", given_name="Jean", family_name="Dupont",
                                additional_name="Pierre"))
    add_identity(card, subtype=0x01)
    card.import_secret(SECRET_TYPE_IDENTITY, 0x00, b"\x05abc", b"")
    exports = card.export_count
    unlocked.show_stored_identities()
    assert ui.shown_identities == [[StoredIdentity("Personal", "Jean-Pierre Dupont", "jp.dupont@example.be"),
                                    StoredIdentity("Work", "Jean Dupont", "jp@company.be")]]
    assert card.export_count == exports  # labels only

    unlocked.lock("test")
    unlocked.show_stored_identities()
    assert ui.notifications[-1] == ("Stored identities", "Unlock the card first.")
    assert len(ui.shown_identities) == 1
