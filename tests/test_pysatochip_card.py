"""PysatochipCard against a fake pysatochip CardConnector (no reader needed)."""

import pytest

import pysatochip.CardConnector as cc_module

from seedkeeper_agent.card import PysatochipCard


class FakeConnector:
    def __init__(self, client=None, card_filter=None):
        self.client = client
        client.cc = self
        self.card_present = False
        self.cardservice = None

    # what pysatochip's RemovalObserver does on insertion
    def insert(self, select_ok=True):
        self.card_present = True
        self.cardservice = object()
        if select_ok:
            self.client.request("update_status", True)

    def remove(self):
        self.card_present = False
        self.cardservice = None

    def set_pin(self, nbr, pin):
        pass


def make(monkeypatch):
    monkeypatch.setattr(cc_module, "CardConnector", FakeConnector)
    card = PysatochipCard()
    return card, card._cc


def test_not_present_until_applet_selected(monkeypatch):
    card, cc = make(monkeypatch)
    cc.card_present, cc.cardservice = True, object()  # inserted, applet not selected yet
    assert not card.is_present()
    cc.client.request("update_status", True)
    assert card.is_present()


def test_card_without_seedkeeper_applet_is_ignored(monkeypatch):
    card, cc = make(monkeypatch)
    cc.insert(select_ok=False)
    assert not card.is_present()


def test_reinsertion_waits_for_selection_again(monkeypatch):
    card, cc = make(monkeypatch)
    cc.insert()
    assert card.is_present()
    cc.remove()
    assert not card.is_present()
    cc.card_present, cc.cardservice = True, object()
    assert not card.is_present()


def test_headers_exports_and_imports_go_through_pysatochip_formats(monkeypatch):
    """The backend must hand the raw label and the subtype to pysatochip's make_header, and
    read them back from pysatochip's parser (list, export and import)."""
    from pysatochip.CardConnector import CardConnector as RealConnector
    from pysatochip.CardDataParser import CardDataParser

    from seedkeeper_agent.card import fingerprint_of
    from seedkeeper_agent.secret_format import SUBTYPE_LABEL_WITH_META, LabelMeta, encode_label, encode_password

    class StoringConnector(FakeConnector):
        def __init__(self, client=None, card_filter=None):
            super().__init__(client, card_filter)
            self.stored = {}

        make_header = RealConnector.make_header  # pure function of its arguments

        def seedkeeper_import_secret(self, secret_dic):
            header = list(bytes.fromhex(secret_dic["header"]))
            data = secret_dic["secret_list"]
            fp = fingerprint_of(bytes(data))
            header[0:2] = [0, 7]
            header[8:12] = list(bytes.fromhex(fp))
            self.stored[7] = (header, data)
            return 7, fp

        def seedkeeper_list_secret_headers(self):
            return [CardDataParser().parse_seedkeeper_header(h) for h, _ in self.stored.values()]

        def seedkeeper_export_secret(self, sid):
            header, data = self.stored[sid]
            d = CardDataParser().parse_seedkeeper_header(header)
            d.update(secret_list=data, fingerprint_from_secret=fingerprint_of(bytes(data)))
            return d

    monkeypatch.setattr(cc_module, "CardConnector", StoringConnector)
    card = PysatochipCard()
    card._cc.insert()
    meta = LabelMeta("", "alice@example.com", "accounts.google.com")
    sid, fp = card.import_secret(0x90, SUBTYPE_LABEL_WITH_META, encode_label(meta), encode_password("pw"))

    [header] = card.list_headers()
    assert (header.sid, header.type, header.subtype, header.fingerprint) == (sid, 0x90, SUBTYPE_LABEL_WITH_META, fp)
    assert header.meta == meta
    exported = card.export_secret(sid)
    assert exported.header.meta == meta and exported.data == encode_password("pw") and exported.fingerprint == fp


class ResettableConnector(FakeConnector):
    """Plays a card that another program resets: the next transmit fails with
    SCARD_W_RESET_CARD, as pyscard reported it in the field."""

    def __init__(self, client=None, card_filter=None):
        super().__init__(client, card_filter)
        self.reset_pending = False
        self.reconnect_fails = False
        self.calls = []
        connector = self

        class Connection:
            def reconnect(self, protocol=None, mode=None, disposition=None):
                connector.calls.append(("reconnect", disposition))
                if connector.reconnect_fails:
                    from smartcard.Exceptions import CardConnectionException
                    raise CardConnectionException("Card not connected")
                connector.reset_pending = False

        class Service:
            connection = Connection()
        self.service = Service()

    def insert(self, select_ok=True):
        super().insert(select_ok)
        self.cardservice = self.service

    def _transmit(self, name):
        self.calls.append(name)
        if self.reset_pending:
            from smartcard.Exceptions import CardConnectionException
            from smartcard.scard import SCARD_W_RESET_CARD
            raise CardConnectionException("Failed to transmit with protocol T1. Card was reset.",
                                          hresult=SCARD_W_RESET_CARD)

    def seedkeeper_list_secret_headers(self):
        self._transmit("list")
        return []

    def card_verify_PIN_simple(self, pin):
        self._transmit("verify")

    def card_select(self):
        self.calls.append("select")

    def card_get_status(self):
        self.calls.append("status")


def make_resettable(monkeypatch):
    monkeypatch.setattr(cc_module, "CardConnector", ResettableConnector)
    card = PysatochipCard()
    card._cc.insert()
    return card, card._cc


def test_card_reset_reconnects_without_resetting_again(monkeypatch):
    from smartcard.scard import SCARD_LEAVE_CARD
    from seedkeeper_agent.card import CardReset
    card, cc = make_resettable(monkeypatch)
    cc.reset_pending = True
    with pytest.raises(CardReset):
        card.list_headers()
    assert cc.calls == ["list", ("reconnect", SCARD_LEAVE_CARD), "select", "status"]
    cc.calls.clear()
    assert card.list_headers() == [] and cc.calls == ["list"]  # works again (after a new PIN)


def test_pin_verify_interrupted_by_a_reset_is_retried(monkeypatch):
    card, cc = make_resettable(monkeypatch)
    cc.reset_pending = True
    card.verify_pin("1234")
    assert cc.calls[0] == "verify" and cc.calls[-1] == "verify" and "select" in cc.calls


def test_failed_reconnect_after_reset_means_no_card(monkeypatch):
    from seedkeeper_agent.card import CardNotPresent
    card, cc = make_resettable(monkeypatch)
    cc.reset_pending = cc.reconnect_fails = True
    with pytest.raises(CardNotPresent):
        card.list_headers()
    assert not card.is_present()  # until pysatochip sees the card selected again


def test_applet_version_is_read_once_per_insertion(monkeypatch):
    card, cc = make(monkeypatch)
    calls = []

    def status():
        calls.append(1)
        return [], 0x90, 0x00, {"protocol_major_version": 0, "protocol_minor_version": 2,
                                "applet_major_version": 0, "applet_minor_version": 1}
    cc.card_get_status = status
    assert card.applet_version() is None  # no card
    cc.insert()
    assert card.applet_version() == (0, 2, 0, 1)
    assert card.applet_version() == (0, 2, 0, 1) and len(calls) == 1
    cc.remove()
    assert card.applet_version() is None
    cc.insert()
    card.applet_version()
    assert len(calls) == 2
    # at insertion, the PIN window reads the tries left: the version comes with it
    cc.remove()
    card.is_present()
    cc.insert()
    cc.card_get_status = lambda: ([], 0x90, 0x00, {"PIN0_remaining_tries": 5, "protocol_major_version": 0,
                                                    "protocol_minor_version": 2, "applet_major_version": 0,
                                                    "applet_minor_version": 3})
    assert card.pin_tries_left() == 5
    cc.card_get_status = None  # not called again
    assert card.applet_version() == (0, 2, 0, 3)
