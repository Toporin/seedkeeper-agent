import pytest

from seedkeeper_agent.constants import SECRET_TYPE_CREDIT_CARD, ErrorCode
from seedkeeper_agent.credit_card import (CreditCardData, CreditCardFormatError, CreditCardLabel, decode_digits,
                                          encode_digits)
from seedkeeper_agent.session import AgentError

LABEL = CreditCardLabel(name="John Doe", first_digits="4111", last_digits="1111")
DATA = CreditCardData(number="4111111111111111", exp="0328", csc="123", given_name="John", family_name="Doe")


def add_card(card, label=LABEL, data=DATA, subtype=0x00):
    sid, _ = card.import_secret(SECRET_TYPE_CREDIT_CARD, subtype, label.encode(), data.encode())
    return sid


def unlock_again(session):
    session.lock("test")
    session.unlock_with_pin("1234")


# ------------------------------------------------------------------ format

def test_digits():
    assert encode_digits("0123") == b"\x01\x23"
    assert encode_digits("123") == b"\x12\x3f"
    assert encode_digits("00123") == b"\x00\x12\x3f"
    assert encode_digits("") == b""
    assert decode_digits(b"\x01\x23") == "0123"
    assert decode_digits(b"\x12\x3f") == "123"
    assert decode_digits(b"") == ""
    with pytest.raises(CreditCardFormatError):
        encode_digits("12a4")
    with pytest.raises(CreditCardFormatError):
        decode_digits(b"\x1a")


def test_label_encoding():
    raw = CreditCardLabel(descriptor="Visa", name="Jo", first_digits="0123", last_digits="4567").encode()
    assert raw == b"\x04Visa\x02Jo\x02\x01\x23\x02\x45\x67"
    assert CreditCardLabel.decode(raw).title() == "Jo - 0123 **** **** 4567"
    # trailing empty fields are omitted, and may be missing when decoding
    assert CreditCardLabel(name="Jo").encode() == b"\x00\x02Jo"
    assert CreditCardLabel.decode(b"\x00\x02Jo") == CreditCardLabel(name="Jo")
    assert CreditCardLabel(descriptor="Work card").title() == "Work card"
    assert CreditCardLabel(first_digits="0123", last_digits="4567").masked_number() == "0123 **** **** 4567"
    assert CreditCardLabel(last_digits="4567").masked_number() == "**** **** **** 4567"
    assert CreditCardLabel(name="Jo").masked_number() == ""


def test_data_roundtrip():
    raw = DATA.encode()
    assert raw[:9] == b"\x08" + bytes.fromhex("4111111111111111")
    assert CreditCardData.decode(raw) == DATA
    assert CreditCardData.decode(CreditCardData(number="12345").encode()) == CreditCardData(number="12345")


@pytest.mark.parametrize("raw", [b"\x05abc", b"\x00\x00\x00\x00\x00", b"\x00\x01\xff"])
def test_malformed(raw):
    with pytest.raises(CreditCardFormatError):
        CreditCardLabel.decode(raw)


def test_label_too_long():
    with pytest.raises(CreditCardFormatError):
        CreditCardLabel(descriptor="x" * 120, name="John Doe").encode()


# ----------------------------------------------------------------- session

def test_listed_without_export(unlocked, card):
    sid = add_card(card)
    add_card(card, label=CreditCardLabel(name="Other"), subtype=0x01)  # unknown subtype: ignored
    card.import_secret(SECRET_TYPE_CREDIT_CARD, 0x00, b"\x09bad", b"")  # malformed label: ignored
    unlock_again(unlocked)
    before = card.export_count
    cards = unlocked.list_credit_cards()
    assert [(c.sid, c.label.title()) for c in cards] == [(sid, "John Doe - 4111 **** **** 1111")]
    assert card.export_count == before


def test_get_credit_card_asks_once_per_site(unlocked, card, ui):
    sid = add_card(card)
    unlock_again(unlocked)
    label, data = unlocked.get_credit_card(sid, "https://shop.example/pay", None, "Browser")
    assert (label.name, data) == ("John Doe", DATA)
    assert ui.confirmations[-1][0] == "Allow credit card fill?"
    assert "John Doe - 4111 **** **** 1111" in ui.confirmations[-1][1]
    count = len(ui.confirmations)
    unlocked.get_credit_card(sid, "https://shop.example/other", None, "Browser")
    assert len(ui.confirmations) == count  # remembered for shop.example


def test_frame_of_another_site_is_named(unlocked, card, ui):
    sid = add_card(card)
    unlock_again(unlocked)
    unlocked.get_credit_card(sid, "https://shop.example/pay", "https://js.payments.example/frame", "Browser")
    assert "js.payments.example, in a frame of shop.example" in ui.confirmations[-1][1]
    count = len(ui.confirmations)
    unlocked.get_credit_card(sid, "https://shop.example/pay", None, "Browser")
    assert len(ui.confirmations) == count + 1  # approved for the frame in this page only


def test_http_page_always_warns(unlocked, card, ui):
    sid = add_card(card)
    unlock_again(unlocked)
    for _ in range(2):
        unlocked.get_credit_card(sid, "http://shop.example/pay", None, "Browser")
        assert ui.confirmations[-1][2] is True
    ui.accept = False
    with pytest.raises(AgentError) as exc:
        unlocked.get_credit_card(sid, "http://shop.example/pay", None, "Browser")
    assert exc.value.code == ErrorCode.ACTION_CANCELLED_OR_DENIED


def test_refused_outside_web_pages(unlocked, card):
    sid = add_card(card)
    unlock_again(unlocked)
    for url, frame in (("file:///tmp/a.html", None), ("https://shop.example/", "chrome-extension://x/y")):
        with pytest.raises(AgentError):
            unlocked.get_credit_card(sid, url, frame, "Browser")


def test_tampered_card_refused(unlocked, card):
    sid = add_card(card)
    unlock_again(unlocked)
    card.relabel(sid, CreditCardLabel(name="Mallory").encode())
    with pytest.raises(AgentError) as exc:
        unlocked.get_credit_card(sid, "https://shop.example/", None, "Browser")
    assert "changed" in exc.value.message


# ---------------------------------------------------------------- protocol

def test_protocol(ext, unlocked, card):
    sid = add_card(card)
    unlock_again(unlocked)
    ext.associate()
    reply = ext.request("get-credit-cards", keys=ext.keys())
    assert reply["count"] == "1"
    assert reply["cards"] == [{"uuid": str(sid), "title": "John Doe - 4111 **** **** 1111", "descriptor": "",
                               "name": "John Doe", "firstDigits": "4111", "lastDigits": "1111"}]
    reply = ext.request("get-credit-card", uuid=str(sid), url="https://shop.example/", keys=ext.keys())
    assert (reply["number"], reply["exp"], reply["csc"]) == ("4111111111111111", "0328", "123")
    assert (reply["name"], reply["givenName"], reply["additionalName"], reply["familyName"]) == \
        ("John Doe", "John", "", "Doe")


def test_protocol_requires_association(ext, unlocked, card):
    sid = add_card(card)
    unlock_again(unlocked)
    assert ext.request("get-credit-cards", keys=[])["errorCode"] == ErrorCode.ASSOCIATION_FAILED
    reply = ext.request("get-credit-card", uuid=str(sid), url="https://shop.example/", keys=[])
    assert reply["errorCode"] == ErrorCode.ASSOCIATION_FAILED
    ext.associate()
    reply = ext.request("get-credit-card", uuid="d-0011-22", url="https://shop.example/", keys=ext.keys())
    assert reply["errorCode"] == ErrorCode.NO_VALID_UUID_PROVIDED


# -------------------------------------------------------------------- save

def test_save_credit_card(ext, unlocked, card, ui):
    ext.associate()
    reply = ext.request("set-credit-card", url="https://shop.example/pay", name="Jane Roe",
                        number="5555555555554444", exp="1130", csc="999", keys=ext.keys())
    assert reply["title"] == "Jane Roe - 5555 **** **** 4444"
    assert ui.confirmations[-1][0] == "Save credit card?"
    assert "expiring 11/30 from shop.example" in ui.confirmations[-1][1]
    assert [c["title"] for c in ext.request("get-credit-cards", keys=ext.keys())["cards"]] == [reply["title"]]

    # indexed after a new unlock too, and filled without asking again on this site
    unlock_again(unlocked)
    count = len(ui.confirmations)
    label, data = unlocked.get_credit_card(int(reply["uuid"]), "https://shop.example/", None, "Browser")
    assert (label.name, data.number, data.exp, data.csc) == ("Jane Roe", "5555555555554444", "1130", "999")
    assert len(ui.confirmations) == count


def test_save_credit_card_long_name_is_shortened(unlocked):
    entry = unlocked.save_credit_card("https://shop.example/", "N" * 200, CreditCardData(number="4111111111111111"),
                                      "Browser")
    assert len(entry.raw_label) <= 127 and entry.label.name.startswith("NNN")


@pytest.mark.parametrize("number,exp,csc", [("4111", "", ""), ("41111111111111x1", "", ""),
                                            ("4111111111111111", "1328", ""), ("4111111111111111", "", "12")])
def test_save_credit_card_refuses_invalid(unlocked, card, number, exp, csc):
    before = len(card.list_headers())
    with pytest.raises(AgentError):
        unlocked.save_credit_card("https://shop.example/", "Jo", CreditCardData(number=number, exp=exp, csc=csc),
                                  "Browser")
    assert len(card.list_headers()) == before


def test_save_credit_card_cancelled(unlocked, card, ui):
    ui.accept = False
    with pytest.raises(AgentError) as exc:
        unlocked.save_credit_card("https://shop.example/", "Jo", CreditCardData(number="4111111111111111"), "B")
    assert exc.value.code == ErrorCode.ACTION_CANCELLED_OR_DENIED
    assert unlocked.list_credit_cards() == []


def test_list_stored_credit_cards(unlocked, card, ui):
    from seedkeeper_agent.ui import StoredCreditCard
    add_card(card)
    # added by another program after unlock, an unknown subtype and an unreadable label
    add_card(card, CreditCardLabel(descriptor="Work", name="ann lee", last_digits="0005"),
             CreditCardData(number="378282246310005"))
    add_card(card, subtype=0x01)
    card.import_secret(SECRET_TYPE_CREDIT_CARD, 0x00, b"\x05abc", b"")
    exports = card.export_count
    unlocked.show_stored_credit_cards()
    assert ui.shown_cards == [[StoredCreditCard("ann lee", "**** **** **** 0005", "Work"),
                               StoredCreditCard("John Doe", "4111 **** **** 1111", "")]]
    assert card.export_count == exports  # labels only

    unlocked.lock("test")
    unlocked.show_stored_credit_cards()
    assert ui.notifications[-1] == ("Stored credit cards", "Unlock the card first.")
    assert len(ui.shown_cards) == 1
