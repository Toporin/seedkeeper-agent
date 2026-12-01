import asyncio
import base64
import hashlib
import json
import threading
from pathlib import Path

import pytest

pytest.importorskip("coincurve")
websockets = pytest.importorskip("websockets")

from seedkeeper_agent import derived_store, nostr_sync as ns  # noqa: E402

SECRET = bytes(range(1, 33))

# Official NIP-44 test vectors: github.com/paulmillr/nip44, commit 671a1f04bcfacaf125b0db68adc45bc9ce0e763b.
# SHA-256 269ed0f6...3ce25040, as published in NIP-44.
VECTORS = json.loads((Path(__file__).parent / "nip44.vectors.json").read_text())["v2"]


def test_vectors_file_is_the_published_one():
    raw = (Path(__file__).parent / "nip44.vectors.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040"


@pytest.mark.parametrize("v", VECTORS["valid"]["get_conversation_key"])
def test_conversation_key(v):
    assert ns.conversation_key(bytes.fromhex(v["sec1"]), v["pub2"]).hex() == v["conversation_key"]


@pytest.mark.parametrize("v", VECTORS["invalid"]["get_conversation_key"])
def test_invalid_conversation_key(v):
    with pytest.raises(Exception):
        ns.conversation_key(bytes.fromhex(v["sec1"]), v["pub2"])


def test_message_keys():
    group = VECTORS["valid"]["get_message_keys"]
    for k in group["keys"]:
        keys = ns.message_keys(bytes.fromhex(group["conversation_key"]), bytes.fromhex(k["nonce"]))
        assert [x.hex() for x in keys] == [k["chacha_key"], k["chacha_nonce"], k["hmac_key"]]


@pytest.mark.parametrize("n,padded", VECTORS["valid"]["calc_padded_len"])
def test_padded_len(n, padded):
    assert ns.calc_padded_len(n) == padded


@pytest.mark.parametrize("v", VECTORS["valid"]["encrypt_decrypt"])
def test_encrypt_decrypt(v):
    sec2 = bytes.fromhex(v["sec2"])
    key = ns.conversation_key(bytes.fromhex(v["sec1"]), ns.public_key_hex(sec2))
    assert key.hex() == v["conversation_key"]
    nonce = bytes.fromhex(v["nonce"])
    assert ns.nip44_encrypt(key, v["plaintext"], nonce) == v["payload"]
    assert ns.nip44_encrypt_bytes(key, v["plaintext"].encode(), nonce) == v["payload"]
    assert ns.nip44_decrypt(key, v["payload"]) == v["plaintext"]


@pytest.mark.parametrize("v", VECTORS["valid"]["encrypt_decrypt_long_msg"])
def test_long_messages(v):
    plaintext = v["pattern"] * v["repeat"]
    assert hashlib.sha256(plaintext.encode()).hexdigest() == v["plaintext_sha256"]
    key = bytes.fromhex(v["conversation_key"])
    payload = ns.nip44_encrypt(key, plaintext, bytes.fromhex(v["nonce"]))
    assert hashlib.sha256(payload.encode()).hexdigest() == v["payload_sha256"]
    assert ns.nip44_decrypt(key, payload) == plaintext


@pytest.mark.parametrize("n", VECTORS["invalid"]["encrypt_msg_lengths"])
def test_invalid_lengths(n):
    with pytest.raises(ValueError):
        ns.nip44_encrypt_bytes(bytes(32), b"x" * n)


@pytest.mark.parametrize("v", VECTORS["invalid"]["decrypt"], ids=lambda v: v["note"])
def test_invalid_payloads(v):
    with pytest.raises(ValueError):
        ns.nip44_decrypt(bytes.fromhex(v["conversation_key"]), v["payload"])


def test_slot_key():
    sk = ns.slot_key(SECRET)
    assert len(sk) == 32 and sk != SECRET and sk == ns.slot_key(SECRET)
    assert ns.slot_key(SECRET, "other") != sk
    assert ns.public_key(SECRET) == ns.public_key_hex(sk)


def test_sign_and_verify():
    sk = ns.slot_key(SECRET)
    pk = ns.public_key_hex(sk)
    ev = ns.sign_event(sk, "content", created_at=1700000000)
    assert ev["kind"] == 30078 and ev["tags"] == [["d", ""]] and len(ev["sig"]) == 128
    assert ns.verify_event(ev, pk)
    for field, value in (("content", "other"), ("created_at", 1700000001), ("kind", 1),
                         ("tags", [["d", "data-sync-v1"]])):
        assert not ns.verify_event({**ev, field: value}, pk)
    other = ns.public_key(bytes(range(2, 34)))
    assert not ns.verify_event({**ev, "pubkey": other}, other)


def test_event_without_d_tag_counts_as_empty():
    sk = ns.slot_key(SECRET)
    ev = ns.sign_event(sk, "content")
    ev["tags"] = []
    eid = ns._event_id(ev)
    import coincurve
    ev["id"], ev["sig"] = eid.hex(), coincurve.PrivateKey(sk).sign_schnorr(eid, bytes(32)).hex()
    assert ns.verify_event(ev, ns.public_key_hex(sk))


class Relay:
    """Minimal NIP-01 relay keeping the newest addressable event (lowest id on equal times)."""

    def __init__(self):
        self.events = {}
        self.published = []
        self.loop = asyncio.new_event_loop()
        started = threading.Event()

        async def handler(ws):
            try:
                async for raw in ws:
                    msg = json.loads(raw)
                    if msg[0] == "EVENT":
                        ev = msg[1]
                        self.published.append(ev)
                        key = (ev["pubkey"], ev["kind"])
                        old = self.events.get(key)
                        if old is None or (ev["created_at"], old["id"]) > (old["created_at"], ev["id"]):
                            self.events[key] = ev
                        await ws.send(json.dumps(["OK", ev["id"], True, ""]))
                    elif msg[0] == "REQ":
                        flt = msg[2]
                        for (pubkey, kind), ev in list(self.events.items()):
                            if pubkey in flt["authors"] and kind in flt["kinds"]:
                                await ws.send(json.dumps(["EVENT", msg[1], ev]))
                        await ws.send(json.dumps(["EOSE", msg[1]]))
            except websockets.ConnectionClosed:
                pass

        async def serve():
            self.server = await websockets.serve(handler, "127.0.0.1", 0)
            self.url = f"ws://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"
            started.set()

        self.thread = threading.Thread(target=lambda: (self.loop.run_until_complete(serve()), self.loop.run_forever()),
                                       daemon=True)
        self.thread.start()
        started.wait(5)

    def stop(self):
        self.loop.call_soon_threadsafe(self.loop.stop)


@pytest.fixture
def relay():
    r = Relay()
    yield r
    r.stop()


def test_put_and_get_through_a_relay(relay):
    assert ns.get(SECRET, [relay.url]) is None
    assert ns.put(SECRET, b"first", [relay.url, "ws://127.0.0.1:1"], created_at=1000) == 1
    assert ns.put(SECRET, b"second", [relay.url], created_at=1001) == 1
    assert ns.get(SECRET, [relay.url, "ws://127.0.0.1:1"]) == (b"second", 1001)


def test_relays_see_neither_header_nor_fingerprint(relay):
    fp = "0a1b2c3d"
    store = derived_store.DerivedStore(fp)
    store.put(derived_store.DerivedEntry("example.com", "alice"))
    blob = derived_store.seal(store, bytes(32))
    ns.put(SECRET, blob, [relay.url])
    [ev] = relay.published
    raw = base64.b64decode(ev["content"])
    assert raw[0] == 2 and len(raw) == 1 + 32 + 2 + ns.calc_padded_len(len(blob)) + 32
    assert b"ZENC" not in raw and bytes.fromhex(fp) not in raw
    assert ev["tags"] == [["d", ""]] and "data-sync" not in json.dumps(ev)
    assert ns.get(SECRET, [relay.url])[0] == blob


def test_equal_times_keep_the_lowest_id(relay):
    other = Relay()
    try:
        ns.put(SECRET, b"one", [relay.url], created_at=1000)
        ns.put(SECRET, b"two", [other.url], created_at=1000)
        ids = {r: next(iter(r.events.values()))["id"] for r in (relay, other)}
        expected = b"one" if ids[relay] < ids[other] else b"two"
        assert ns.get(SECRET, [relay.url, other.url]) == (expected, 1000)
    finally:
        other.stop()


def test_undecryptable_newest_falls_back(relay):
    ns.put(SECRET, b"genuine", [relay.url], created_at=1000)
    sk = ns.slot_key(SECRET)
    other = Relay()
    try:
        bad = ns.sign_event(sk, "AgAA" + "A" * 200, created_at=2000)  # signed, but not valid NIP-44
        asyncio.run(ns._publish(other.url, bad))
        assert ns.get(SECRET, [relay.url, other.url]) == (b"genuine", 1000)
    finally:
        other.stop()


def test_forged_event_is_ignored(relay):
    ns.put(SECRET, b"genuine", [relay.url], created_at=1000)
    pk = ns.public_key(SECRET)
    relay.events[(pk, 30078)] = dict(relay.events[(pk, 30078)], created_at=2000)  # breaks id and signature
    assert ns.get(SECRET, [relay.url]) is None


def test_oversize_blob_is_not_published(relay):
    with pytest.raises(ValueError):
        ns.put(SECRET, bytes(ns.MAX_SYNC_BLOB + 1), [relay.url])
    assert relay.published == []
    # the largest blob gives an event under strfry's default limit of 65536 bytes
    ns.put(SECRET, bytes(ns.MAX_SYNC_BLOB), [relay.url])
    assert len(json.dumps(relay.published[-1], separators=(",", ":"))) < 65536


def _payload(key: bytes, padded: bytes, nonce: bytes = bytes(range(32))) -> str:
    import hmac as hmac_
    chacha_key, chacha_nonce, hmac_key = ns.message_keys(key, nonce)
    ct = ns._chacha20(chacha_key, chacha_nonce, padded)
    mac = hmac_.new(hmac_key, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(b"\x02" + nonce + ct + mac).decode()


def test_extended_length_prefix_is_decrypted():
    """NIP-44 revision of June 2026: 6-byte prefix (0, 0, u32) for 65536 bytes or more."""
    key, data = bytes(range(32)), b"y" * 70000
    padded = b"\x00\x00" + len(data).to_bytes(4, "big") + data + bytes(ns.calc_padded_len(len(data)) - len(data))
    assert ns.nip44_decrypt_bytes(key, _payload(key, padded)) == data
    # an extended prefix with a small length is malformed
    small = b"\x00\x00" + (100).to_bytes(4, "big") + b"z" * 100 + bytes(ns.calc_padded_len(100) - 100)
    with pytest.raises(ValueError):
        ns.nip44_decrypt_bytes(key, _payload(key, small))
