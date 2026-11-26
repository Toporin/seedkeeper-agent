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
