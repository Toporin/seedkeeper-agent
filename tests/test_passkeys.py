"""Passkey bridge: CTAPHID framing, the uhid device, the bridge against a simulated FIDO
applet, and the applet switching of PysatochipCard (no reader, no /dev/uhid needed)."""

import os
import socket
import struct
import threading
import time

import pytest

import pysatochip.CardConnector as cc_module

from seedkeeper_agent import ctaphid, uhid
from seedkeeper_agent.card import CardBackend, CardNotPresent, PysatochipCard
from seedkeeper_agent.passkeys import (CTAP_ERR_KEEPALIVE_CANCEL, CTAP_ERR_OPERATION_DENIED, PasskeyBridge,
                                       cbor_decode, describe_request, parse_apdu)
from seedkeeper_agent.ui import ScriptedUserInterface

CID = b"\x01\x02\x03\x04"


# ------------------------------------------------------------------ CTAPHID framing

def test_encode_and_assemble_a_long_message():
    data = bytes(range(256)) * 2
    packets = ctaphid.encode(CID, ctaphid.CBOR, data)
    assert all(len(p) == 64 for p in packets)
    assert len(packets) == 1 + -(-(len(data) - 57) // 59)
    assembler = ctaphid.Assembler()
    results = [assembler.feed(p) for p in packets]
    assert results[:-1] == [None] * (len(packets) - 1)
    assert (results[-1].cid, results[-1].cmd, results[-1].data) == (CID, ctaphid.CBOR, data)


def test_wrong_sequence_and_busy_channel_are_reported():
    packets = ctaphid.encode(CID, ctaphid.CBOR, bytes(100))
    assembler = ctaphid.Assembler()
    assembler.feed(packets[0])
    with pytest.raises(ctaphid.FramingError) as busy:
        assembler.feed(ctaphid.encode(b"\x09\x09\x09\x09", ctaphid.PING, b"x")[0])
    assert busy.value.code == ctaphid.ERR_CHANNEL_BUSY
    wrong = packets[1][:4] + b"\x05" + packets[1][5:]
    with pytest.raises(ctaphid.FramingError) as seq:
        assembler.feed(wrong)
    assert seq.value.code == ctaphid.ERR_INVALID_SEQ


def test_cbor_and_apdu_parsing():
    # {1: "example.com", 5: {"up": false}}
    request = bytes.fromhex("a2016b6578616d706c652e636f6d05a1627570f4")
    assert cbor_decode(request) == {1: "example.com", 5: {"up": False}}
    assert describe_request(0x02, request) is None  # up=false: no confirmation
    title, text, _ = describe_request(0x02, bytes.fromhex("a1016b6578616d706c652e636f6d"))
    assert "example.com" in text
    assert describe_request(0x02, b"\xff\xff") is not None  # undecodable: still confirmed
    assert describe_request(0x06, b"") is None  # clientPIN
    assert parse_apdu(bytes.fromhex("00010000000003aabbcc0000")) == (0, 1, 0, 0, b"\xaa\xbb\xcc")
    assert parse_apdu(bytes.fromhex("0002030003aabbcc00")) == (0, 2, 3, 0, b"\xaa\xbb\xcc")
    assert parse_apdu(bytes.fromhex("0003000000")) == (0, 3, 0, 0, b"")


# --------------------------------------------------------------------------- uhid

def test_uhid_create_output_input_and_destroy():
    ours, kernel = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    received = []
    device = uhid.UhidDevice("dev", 0x1234, 0x5678, ctaphid.REPORT_DESCRIPTOR, received.append,
                             fd=os.dup(ours.fileno()))
    try:
        create = kernel.recv(8192)
        assert len(create) == uhid.EVENT_SIZE
        kind, name, rd_size, bus, vendor, product = struct.unpack_from("<I128s128xHHII", create)
        assert (kind, name.rstrip(b"\0"), rd_size, bus, vendor, product) == \
            (uhid.UHID_CREATE2, b"dev", len(ctaphid.REPORT_DESCRIPTOR), uhid.BUS_USB, 0x1234, 0x5678)
        assert create[280:280 + rd_size] == ctaphid.REPORT_DESCRIPTOR

        report = b"\0" + bytes(range(64))  # report number 0, then the report
        event = struct.pack("<I", uhid.UHID_OUTPUT) + report.ljust(uhid.UHID_DATA_MAX, b"\0") \
            + struct.pack("<HB", len(report), 1)
        kernel.send(event.ljust(uhid.EVENT_SIZE, b"\0"))
        deadline = time.time() + 2
        while not received and time.time() < deadline:
            time.sleep(0.01)
        assert received == [report]

        device.send(b"\x42" * 64)
        sent = kernel.recv(8192)
        assert struct.unpack_from("<IH", sent) == (uhid.UHID_INPUT2, 64) and sent[6:70] == b"\x42" * 64
    finally:
        device.destroy()
    assert struct.unpack_from("<I", kernel.recv(8192)) == (uhid.UHID_DESTROY,)


# --------------------------------------------------------- bridge, simulated applet

INFO = bytes.fromhex("00a10181684649444f5f325f30")  # OK, {1: ["FIDO_2_0"]}


class FakeFidoCard(CardBackend):
    """A card with a FIDO applet answering CTAP2 over ISO 7816, with chaining and 61xx."""

    supports_fido = True

    def __init__(self):
        self.present = True
        self.selected = "seedkeeper"
        self.apdus = []
        self.requests = []  # complete CTAP2 requests
        self.responses = {0x04: INFO}
        self.keep_pin = False
        self.hold = None
        self.released = 0
        self._chained = b""
        self._pending = b""

    def is_present(self):
        return self.present

    def fido_select(self):
        if not self.present:
            raise CardNotPresent("no card")
        self.selected = "fido"
        return b"FIDO_2_0"

    def fido_transmit(self, apdu):
        if not self.present:
            raise CardNotPresent("no card")
        if self.selected != "fido":
            self.fido_select()
        self.apdus.append(apdu)
        cla, ins = apdu[0], apdu[1]
        if ins == 0xC0:
            return self._out()
        assert ins == 0x10
        data = apdu[5:5 + apdu[4]]
        if cla == 0x90:
            self._chained += data
            return b"", 0x9000
        request, self._chained = self._chained + data, b""
        self.requests.append(request)
        self._pending = self.responses.get(request[0], b"\x00")
        return self._out()

    def _out(self):
        chunk, self._pending = self._pending[:256], self._pending[256:]
        return chunk, (0x6100 | min(len(self._pending), 255)) if self._pending else 0x9000

    def fido_hold(self, seconds):
        self.hold = seconds

    def fido_release(self, force=False):
        if self.selected == "fido" and (force or self.hold is not None):
            self.selected = "seedkeeper"
            self.released += 1


class FakeDevice:
    def __init__(self, on_output, on_close):
        self.on_output, self.on_close = on_output, on_close
        self.sent = []
        self.destroyed = False

    def send(self, report):
        self.sent.append(report)

    def destroy(self):
        self.destroyed = True


class BlockingUI(ScriptedUserInterface):
    """confirm() waits until cancelled (or `answer` is set)."""

    def __init__(self):
        super().__init__(accept=False)
        self.opened = threading.Event()
        self.answer = None

    def confirm(self, title, text, remember_option=False, warning=False, cancel=None):
        self.confirmations.append((title, text, warning))
        self.opened.set()
        while not cancel.is_set() and self.answer is None:
            time.sleep(0.01)
        return bool(self.answer), False


def make_bridge(ui=None):
    card = FakeFidoCard()
    devices = []

    def factory(on_output, on_close):
        devices.append(FakeDevice(on_output, on_close))
        return devices[-1]
    bridge = PasskeyBridge(card, ui or ScriptedUserInterface(accept=True), device_factory=factory)
    bridge.tick()  # probes the card and creates the device
    assert len(devices) == 1
    return bridge, card, devices[0]


def request(bridge, device, cmd, data, cid=CID, wait=True):
    """Send a request; return the response (cmd, data), skipping keepalives."""
    start = len(device.sent)
    for packet in ctaphid.encode(cid, cmd, data):
        bridge.on_report(b"\0" + packet)
    if not wait:
        return None
    deadline = time.time() + 5
    while time.time() < deadline:
        assembler = ctaphid.Assembler()
        for packet in device.sent[start:]:
            message = assembler.feed(packet)
            if message is not None and message.cmd != ctaphid.KEEPALIVE:
                return message.cmd, message.data
        time.sleep(0.01)
    raise AssertionError("no response")


def open_channel(bridge, device):
    bridge._next_channel = CID
    cmd, data = request(bridge, device, ctaphid.INIT, b"N" * 8, cid=ctaphid.BROADCAST_CID)
    assert cmd == ctaphid.INIT and data[:8] == b"N" * 8 and data[8:12] == CID
    assert data[16] == ctaphid.CAPABILITY_CBOR
    return CID


def test_probe_reads_info_once_and_selects_seedkeeper_again():
    bridge, card, device = make_bridge()
    assert card.requests == [b"\x04"] and card.selected == "seedkeeper"
    assert card.keep_pin is False  # set by start(), not by the probe
    open_channel(bridge, device)
    assert request(bridge, device, ctaphid.CBOR, b"\x04") == (ctaphid.CBOR, INFO)
    assert card.requests == [b"\x04"]  # answered from memory: the applet is not selected again


def test_make_credential_is_confirmed_then_sent_to_the_card():
    ui = ScriptedUserInterface(accept=True)
    bridge, card, device = make_bridge(ui)
    open_channel(bridge, device)
    # {2: {"id": "example.com"}, 3: {"name": "alice"}} plus padding to need chaining
    params = bytes.fromhex("a302a16269646b6578616d706c652e636f6d03a1646e616d6565616c69636501") + b"\x59\x01\x2c" \
        + bytes(300)
    card.responses[0x01] = b"\x00" + bytes(range(256)) * 3  # long: GET RESPONSE needed
    cmd, data = request(bridge, device, ctaphid.CBOR, b"\x01" + params)
    assert (cmd, data) == (ctaphid.CBOR, card.responses[0x01])
    assert card.requests[-1] == b"\x01" + params
    assert [a[0] for a in card.apdus if a[1] == 0x10][-2:] == [0x90, 0x80]  # 336 bytes: chained
    title, text, _ = ui.confirmations[-1]
    assert title == "Create a passkey" and "example.com" in text and "alice" in text
    assert card.hold == PasskeyBridge.IDLE_RELEASE
    # getInfo may have changed (e.g. remaining discoverable credentials): read from the card again
    request(bridge, device, ctaphid.CBOR, b"\x04")
    assert card.requests[-1] == b"\x04"


def test_denied_sign_in_never_reaches_the_card():
    bridge, card, device = make_bridge(ScriptedUserInterface(accept=False))
    open_channel(bridge, device)
    before = len(card.requests)
    assert request(bridge, device, ctaphid.CBOR, bytes.fromhex("02a1016b6578616d706c652e636f6d")) == \
        (ctaphid.CBOR, bytes([CTAP_ERR_OPERATION_DENIED]))
    assert len(card.requests) == before


def test_silent_assertion_is_not_confirmed():
    ui = ScriptedUserInterface(accept=False)
    bridge, card, device = make_bridge(ui)
    open_channel(bridge, device)
    silent = bytes.fromhex("02a2016b6578616d706c652e636f6d05a1627570f4")
    assert request(bridge, device, ctaphid.CBOR, silent) == (ctaphid.CBOR, b"\x00")
    assert ui.confirmations == [] and card.requests[-1] == silent


def test_cancel_closes_the_prompt_and_keepalive_reports_waiting_for_touch():
    ui = BlockingUI()
    bridge, card, device = make_bridge(ui)
    open_channel(bridge, device)
    start = len(device.sent)
    request(bridge, device, ctaphid.CBOR, bytes.fromhex("02a1016b6578616d706c652e636f6d"), wait=False)
    assert ui.opened.wait(2)
    assert card.hold is None  # FIDO applet kept selected while the user decides
    time.sleep(0.25)
    keepalives = [p for p in device.sent[start:] if p[4] == 0x80 | ctaphid.KEEPALIVE]
    assert keepalives and keepalives[-1][7] == ctaphid.STATUS_UPNEEDED
    # another channel is busy meanwhile
    assert request(bridge, device, ctaphid.CBOR, b"\x04", cid=b"\x07\x07\x07\x07")[0] == ctaphid.ERROR
    start = len(device.sent)
    request(bridge, device, ctaphid.CANCEL, b"", wait=False)
    deadline = time.time() + 2
    while time.time() < deadline:
        done = [p for p in device.sent[start:] if p[4] == 0x80 | ctaphid.CBOR]
        if done:
            break
        time.sleep(0.01)
    assert done and done[0][7] == CTAP_ERR_KEEPALIVE_CANCEL


def test_card_removal_removes_the_device_and_insertion_creates_it_again():
    bridge, card, device = make_bridge()
    card.present = False
    bridge.tick()
    assert device.destroyed
    card.present = True
    bridge.tick()
    assert card.requests == [b"\x04", b"\x04"]  # probed again


def test_idle_tick_selects_the_seedkeeper_applet_again():
    bridge, card, device = make_bridge()
    open_channel(bridge, device)
    request(bridge, device, ctaphid.CBOR, bytes.fromhex("02a1016b6578616d706c652e636f6d"))
    assert card.selected == "fido"
    bridge.tick()
    assert card.selected == "fido"  # still within IDLE_RELEASE
    bridge._last_request -= PasskeyBridge.IDLE_RELEASE + 1
    bridge.tick()
    assert card.selected == "seedkeeper"


# ------------------------------------------------------- PysatochipCard switching

class SwitchingConnector:
    """Fake pysatochip CardConnector whose connection records raw APDUs."""

    def __init__(self, client=None, card_filter=None):
        self.client = client
        client.cc = self
        self.card_present = True
        self.pin = None
        self.log = []
        connector = self

        class Connection:
            def transmit(self, apdu):
                connector.log.append(("raw", bytes(apdu)))
                return [0x46], 0x90, 0x00

        class Service:
            connection = Connection()
        self.cardservice = Service()
        client.request("update_status", True)

    def set_pin(self, nbr, pin):
        self.pin = pin

    def card_verify_PIN_simple(self, pin=None):
        self.log.append(("verify", pin))
        if pin is not None:
            self.pin = list(pin.encode())
        elif self.pin is None:
            raise cc_module.PinRequiredError("no PIN")
        return [], 0x90, 0x00

    def card_select(self):
        self.log.append(("select-seedkeeper",))
        return [], 0x90, 0x00

    def card_logout_all(self):
        self.log.append(("logout",))

    def seedkeeper_list_secret_headers(self):
        self.log.append(("list",))
        return []


@pytest.fixture
def real_card(monkeypatch):
    monkeypatch.setattr(cc_module, "CardConnector", SwitchingConnector)
    card = PysatochipCard()
    return card, card._cc


def test_pin_is_kept_only_for_the_bridge(real_card):
    card, cc = real_card
    card.verify_pin("1234")
    assert cc.pin is None  # default: the agent asks again rather than replay it
    card.keep_pin = True
    card.verify_pin("1234")
    assert cc.pin == list(b"1234")
    card.logout()
    assert cc.pin is None


def test_seedkeeper_command_after_fido_selects_and_logs_in_again(real_card):
    card, cc = real_card
    card.keep_pin = True
    card.verify_pin("1234")
    card.fido_select()
    assert cc.log[-1] == ("raw", b"\x00\xa4\x04\x00\x08" + PysatochipCard.FIDO_AID + b"\x00")
    card.fido_transmit(b"\x80\x10\x00\x00\x01\x04\x00")
    cc.log.clear()
    card.list_headers()
    assert cc.log == [("select-seedkeeper",), ("verify", None), ("list",)]


def test_logout_during_a_ceremony_sends_nothing_to_the_fido_applet(real_card):
    card, cc = real_card
    card.keep_pin = True
    card.verify_pin("1234")
    card.fido_select()
    cc.log.clear()
    card.logout()
    assert cc.log == [] and cc.pin is None
    card.fido_release(force=True)
    assert cc.log == [("select-seedkeeper",)]  # no PIN kept anymore: stays locked


def test_seedkeeper_command_waits_for_the_end_of_the_hold(real_card):
    card, cc = real_card
    card.fido_select()
    card.fido_hold(None)
    done = threading.Event()
    threading.Thread(target=lambda: (card.list_headers(), done.set()), daemon=True).start()
    assert not done.wait(0.3)
    card.fido_hold(0)
    assert done.wait(2)
    assert ("select-seedkeeper",) in cc.log
