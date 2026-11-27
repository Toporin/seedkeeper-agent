"""PysatochipCard against a fake pysatochip CardConnector (no reader needed)."""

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
