import base64
import json
import os

import pytest
from nacl.public import Box, PrivateKey, PublicKey
from nacl.utils import random as nacl_random

from seedkeeper_agent.card import MockCard
from seedkeeper_agent.config import Config
from seedkeeper_agent.protocol import ProtocolHandler, increment_nonce
from seedkeeper_agent.session import Session
from seedkeeper_agent.ui import ScriptedUserInterface


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def b64(raw):
    return base64.b64encode(raw).decode()


class FakeExtension:
    """Speaks keepassxc-protocol like background/client.js and keepass.js."""

    def __init__(self, send):
        self.send = send  # callable(request dict) -> reply dict
        self.key = PrivateKey.generate()
        self.client_id = b64(nacl_random(24))
        self.server_key = None
        self.id_key = b64(bytes(PrivateKey.generate().public_key))
        self.assoc_id = None

    def change_public_keys(self):
        nonce = nacl_random(24)
        reply = self.send({"action": "change-public-keys", "publicKey": b64(bytes(self.key.public_key)),
                           "nonce": b64(nonce), "clientID": self.client_id})
        assert reply["success"] == "true"
        assert reply["nonce"] == b64(increment_nonce(nonce))
        self.server_key = PublicKey(base64.b64decode(reply["publicKey"]))
        return reply

    def request(self, action, trigger_unlock=False, **fields):
        nonce = nacl_random(24)
        message = dict(action=action, **fields)
        box = Box(self.key, self.server_key)
        request = {"action": action, "nonce": b64(nonce), "clientID": self.client_id,
                   "message": b64(box.encrypt(json.dumps(message).encode(), nonce).ciphertext)}
        if trigger_unlock:
            request["triggerUnlock"] = "true"
        reply = self.send(request)
        if "message" not in reply:
            return reply  # clear-text error
        expected = increment_nonce(nonce)
        assert reply["nonce"] == b64(expected)
        body = json.loads(box.decrypt(base64.b64decode(reply["message"]), expected))
        assert body["nonce"] == b64(expected)
        return body

    def keys(self):
        return [{"id": self.assoc_id, "key": self.id_key}]

    def associate(self):
        body = self.request("associate", key=b64(bytes(self.key.public_key)), idKey=self.id_key)
        self.assoc_id = body["id"]
        return body


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def card():
    return MockCard(pin="1234")


@pytest.fixture
def config(tmp_path):
    return Config(tmp_path / "config.json")


@pytest.fixture
def ui():
    return ScriptedUserInterface(pin="1234", accept=True, remember=True)


@pytest.fixture
def session(card, config, ui, clock):
    s = Session(card, config, ui, clock=clock, sleep=clock.sleep)
    s.poll = s.poll  # explicit: tests call poll() themselves
    return s


@pytest.fixture
def unlocked(session):
    session.ui.pin = "1234"
    session.config.settings["prompt_pin_on_card_insert"] = False
    session.poll()
    session.unlock_with_pin("1234")
    return session


@pytest.fixture
def handler(unlocked):
    return ProtocolHandler(unlocked)


@pytest.fixture
def ext(handler):
    e = FakeExtension(lambda req: handler.handle(req, "Test Browser"))
    e.change_public_keys()
    return e
