"""Share one encrypted store through public Nostr relays (NIP-78, kind 30078).

Two layers of encryption:
- inside, the store file itself (derived_store.seal(): "ZENC" header, AES-256-GCM with
  the store key);
- outside, NIP-44 v2 to the event's own public key, so relays see neither the ZENC
  header nor the master password fingerprint, and the size is padded. NIP-44 is applied
  to the file's raw bytes (no inner base64): the payload has the standard NIP-44 v2
  format, but its plaintext is binary, so a generic NIP-44 library needs its byte-level
  functions to read it.

The event key: the 32-byte sync secret (the card's derivation of the master password
with the salt "data-sync-v1") goes through HKDF (slot_key) to give a secp256k1 private
key. Its x-only public key names the blob; only the card holder can sign a new version.

The d tag is empty (the protocol default), so nothing in the event names the
application. Kind 30078 is addressable: relays keep the newest event per (pubkey, kind,
d tag), so put() replaces the previous version in one signed event. Relays promise
nothing, so put() writes to several relays and get() reads them all and keeps the
newest valid event.

Needs the optional dependencies coincurve and websockets (pip install '.[sync]').
"""

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Iterable, List, NamedTuple, Optional, Tuple

logger = logging.getLogger(__name__)

DEFAULT_RELAYS = ["wss://relay.damus.io", "wss://nos.lol", "wss://relay.snort.social",
                  "wss://nostr.mom", "wss://relay.nostr.net"]
KIND = 30078
D_TAG = ""
SLOT = "default"
TIMEOUT = 5.0
MAX_EVENT_BYTES = 256 * 1024  # accepted from relays
# Largest blob published: strfry (used by many relays) refuses events over 65536 bytes of
# JSON by default. A 40960-byte plaintext pads to 40960 and gives an event of about 55 KB;
# the next padding size (49152) would not fit.
MAX_SYNC_BLOB = 40960
VIEWER_URL = "https://njump.me/"  # web viewer for NIP-19 addresses, shown to the user
MAX_ADDRESS_RELAYS = 3  # relay hints in an naddr or nevent

_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # secp256k1 order


def unavailable_reason() -> str:
    """Why sync cannot run here ("" if it can): the ImportError of coincurve or websockets, e.g. a module or native
    library missing from a packaged build."""
    try:
        import coincurve  # noqa: F401  (loads its native secp256k1 module through cffi)
        import websockets
        websockets.connect  # noqa: B018  (lazy: imports websockets.asyncio.client)
        return ""
    except ImportError as exc:
        return str(exc) or type(exc).__name__


def available() -> bool:
    return not unavailable_reason()


# ------------------------------------------------------------------ keys

def slot_key(secret: bytes, slot: str = SLOT) -> bytes:
    """secp256k1 private key of one slot, derived from the sync secret with HKDF-SHA256."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    for ctr in range(256):
        key = HKDF(hashes.SHA256(), 32, salt=b"nostr-blob/v1", info=f"slot:{slot}:{ctr}".encode()).derive(secret)
        if 0 < int.from_bytes(key, "big") < _N:
            return key
    raise ValueError("cannot derive a slot key")  # probability about 2^-32768


def public_key_hex(sk: bytes) -> str:
    import coincurve
    return coincurve.PublicKeyXOnly.from_secret(sk).format().hex()


def public_key(secret: bytes) -> str:
    """Public key under which the blob of this sync secret is published."""
    return public_key_hex(slot_key(secret))


# ------------------------------------------------------------- NIP-44 v2

NIP44_VERSION = 2
NIP44_MAX_PLAINTEXT = 65535  # 2-byte length prefix (extended 6-byte prefix: decrypted, never produced)
_EXTENDED_THRESHOLD = 65536


def conversation_key(sk: bytes, pub_hex: str) -> bytes:
    import coincurve
    if len(sk) != 32 or not 0 < int.from_bytes(sk, "big") < _N:
        raise ValueError("invalid private key")
    shared_x = coincurve.PublicKey(b"\x02" + bytes.fromhex(pub_hex)).multiply(sk).format()[1:33]
    return hmac.new(b"nip44-v2", shared_x, hashlib.sha256).digest()  # HKDF-extract


def message_keys(conv_key: bytes, nonce: bytes) -> Tuple[bytes, bytes, bytes]:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    if len(conv_key) != 32 or len(nonce) != 32:
        raise ValueError("invalid conversation key or nonce")
    keys = HKDFExpand(hashes.SHA256(), 76, info=nonce).derive(conv_key)
    return keys[:32], keys[32:44], keys[44:]  # chacha key, chacha nonce, hmac key


def calc_padded_len(n: int) -> int:
    if n <= 32:
        return 32
    next_power = 1 << (n - 1).bit_length()
    chunk = 32 if next_power <= 256 else next_power // 8
    return chunk * ((n - 1) // chunk + 1)


def _chacha20(key: bytes, nonce12: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    return Cipher(algorithms.ChaCha20(key, b"\x00\x00\x00\x00" + nonce12), mode=None).encryptor().update(data)


def nip44_encrypt_bytes(conv_key: bytes, data: bytes, nonce: Optional[bytes] = None) -> str:
    if not 1 <= len(data) <= NIP44_MAX_PLAINTEXT:
        raise ValueError("NIP-44 plaintext must be 1 to 65535 bytes")
    nonce = nonce if nonce is not None else os.urandom(32)
    chacha_key, chacha_nonce, hmac_key = message_keys(conv_key, nonce)
    padded = len(data).to_bytes(2, "big") + data + bytes(calc_padded_len(len(data)) - len(data))
    ciphertext = _chacha20(chacha_key, chacha_nonce, padded)
    mac = hmac.new(hmac_key, nonce + ciphertext, hashlib.sha256).digest()
    return base64.b64encode(bytes([NIP44_VERSION]) + nonce + ciphertext + mac).decode("ascii")


def nip44_decrypt_bytes(conv_key: bytes, payload: str) -> bytes:
    if not payload or payload[0] == "#":
        raise ValueError("unknown NIP-44 version")
    if len(payload) < 132:
        raise ValueError("invalid NIP-44 payload size")
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid base64") from None
    if len(raw) < 99:
        raise ValueError("invalid NIP-44 data size")
    if raw[0] != NIP44_VERSION:
        raise ValueError(f"unknown NIP-44 version {raw[0]}")
    nonce, ciphertext, mac = raw[1:33], raw[33:-32], raw[-32:]
    chacha_key, chacha_nonce, hmac_key = message_keys(conv_key, nonce)
    if not hmac.compare_digest(mac, hmac.new(hmac_key, nonce + ciphertext, hashlib.sha256).digest()):
        raise ValueError("invalid MAC")
    padded = _chacha20(chacha_key, chacha_nonce, ciphertext)
    length, prefix = int.from_bytes(padded[:2], "big"), 2
    if length == 0:  # extended prefix (NIP-44 revision of June 2026)
        length, prefix = int.from_bytes(padded[2:6], "big"), 6
        if length < _EXTENDED_THRESHOLD:
            raise ValueError("invalid padding")
    data = padded[prefix:prefix + length]
    if len(data) != length or len(padded) != prefix + calc_padded_len(length):
        raise ValueError("invalid padding")
    return data


def nip44_encrypt(conv_key: bytes, plaintext: str, nonce: Optional[bytes] = None) -> str:
    return nip44_encrypt_bytes(conv_key, plaintext.encode("utf-8"), nonce)


def nip44_decrypt(conv_key: bytes, payload: str) -> str:
    return nip44_decrypt_bytes(conv_key, payload).decode("utf-8")


# ----------------------------------------------------------------- NIP-19

_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _hrp_expand(hrp: str) -> List[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert_bits(data, from_bits: int, to_bits: int, pad: bool) -> List[int]:
    acc, bits, out, maxv = 0, 0, [], (1 << to_bits) - 1
    for value in data:
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & maxv)
    if pad and bits:
        out.append((acc << (to_bits - bits)) & maxv)
    elif not pad and (bits >= from_bits or (acc << (to_bits - bits)) & maxv):
        raise ValueError("invalid padding")
    return out


def bech32_encode(hrp: str, data: bytes) -> str:
    """Bech32 (BIP-173), without its 90-character limit, as NIP-19 uses it."""
    words = _convert_bits(data, 8, 5, True)
    polymod = _polymod(_hrp_expand(hrp) + words + [0] * 6) ^ 1
    return hrp + "1" + "".join(_BECH32[w] for w in words + [(polymod >> 5 * (5 - i)) & 31 for i in range(6)])


def bech32_decode(text: str) -> Tuple[str, bytes]:
    text = text.lower()
    hrp, _, rest = text.rpartition("1")
    if not hrp or len(rest) < 6 or any(c not in _BECH32 for c in rest):
        raise ValueError("not a bech32 string")
    words = [_BECH32.index(c) for c in rest]
    if _polymod(_hrp_expand(hrp) + words) != 1:
        raise ValueError("bad bech32 checksum")
    return hrp, bytes(_convert_bits(words[:-6], 5, 8, False))


def _tlv(items) -> bytes:
    return b"".join(bytes([t, len(v)]) + v for t, v in items)


def _relay_hints(relays: Iterable[str]) -> list:
    return [(1, r.encode("ascii")) for r in list(relays)[:MAX_ADDRESS_RELAYS] if len(r) < 256 and r.isascii()]


def naddr(pubkey: str, relays: Iterable[str] = (), kind: int = KIND, identifier: str = D_TAG) -> str:
    """NIP-19 address of an addressable event: always resolves to its newest version."""
    return bech32_encode("naddr", _tlv([(0, identifier.encode("utf-8")), *_relay_hints(relays),
                                        (2, bytes.fromhex(pubkey)), (3, kind.to_bytes(4, "big"))]))


def nevent(event_id: str, relays: Iterable[str] = (), author: str = "", kind: int = KIND) -> str:
    """NIP-19 reference to one event (this version only: relays drop it once replaced)."""
    items = [(0, bytes.fromhex(event_id)), *_relay_hints(relays)]
    if author:
        items.append((2, bytes.fromhex(author)))
    items.append((3, kind.to_bytes(4, "big")))
    return bech32_encode("nevent", _tlv(items))


class Published(NamedTuple):
    accepted: List[str]  # relays that accepted the event
    event_id: str
    pubkey: str


class Fetched(NamedTuple):
    blob: bytes
    created_at: int
    event_id: str
    pubkey: str
    relays: List[str]  # relays that returned this event


# ---------------------------------------------------------------- events

def _event_id(ev: dict) -> bytes:
    return hashlib.sha256(json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                                     separators=(",", ":"), ensure_ascii=False).encode("utf-8")).digest()


def sign_event(sk: bytes, content: str, created_at: Optional[int] = None) -> dict:
    import coincurve
    ev = {"pubkey": public_key_hex(sk), "created_at": int(created_at if created_at is not None else time.time()),
          "kind": KIND, "tags": [["d", D_TAG]], "content": content}
    event_id = _event_id(ev)
    ev["id"] = event_id.hex()
    ev["sig"] = coincurve.PrivateKey(sk).sign_schnorr(event_id, os.urandom(32)).hex()
    return ev


def verify_event(ev, pubkey: str) -> bool:
    import coincurve
    try:
        d = next((t[1] for t in ev["tags"] if len(t) > 1 and t[0] == "d"), "")  # no d tag means ""
        if ev["pubkey"] != pubkey or ev["kind"] != KIND or d != D_TAG:
            return False
        event_id = _event_id(ev)
        return event_id.hex() == ev["id"] and coincurve.PublicKeyXOnly(bytes.fromhex(pubkey)).verify(
            bytes.fromhex(ev["sig"]), event_id)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


_ssl_context_cache = None


def ssl_context():
    """TLS context for wss:// relays: the system's CA certificates plus certifi's. The macOS
    app is built with python.org's Python, whose OpenSSL does not read the macOS keychain, so
    without certifi it has no CA certificate at all and every relay fails verification."""
    global _ssl_context_cache
    if _ssl_context_cache is None:
        import ssl
        ctx = ssl.create_default_context()
        try:
            import certifi
            ctx.load_verify_locations(cafile=certifi.where())
        except (ImportError, OSError) as exc:
            logger.warning("certifi CA certificates not loaded: %r", exc)
        _ssl_context_cache = ctx
    return _ssl_context_cache


def _connect(url: str):
    import websockets
    tls = {"ssl": ssl_context()} if url.startswith("wss://") else {}
    return websockets.connect(url, open_timeout=TIMEOUT, close_timeout=1, max_size=MAX_EVENT_BYTES, **tls)


async def _publish(url: str, ev: dict) -> bool:
    try:
        async with _connect(url) as ws:
            await ws.send(json.dumps(["EVENT", ev]))
            while True:
                msg = json.loads(await asyncio.wait_for(ws.recv(), TIMEOUT))
                if msg[0] == "OK" and msg[1] == ev["id"]:
                    if not msg[2]:
                        logger.info("relay %s refused the event: %s", url, msg[3] if len(msg) > 3 else "")
                    return bool(msg[2])
    except Exception as exc:
        logger.info("relay %s: publish failed: %r", url, exc)
        return False


async def _query(url: str, pubkey: str) -> Tuple[List[dict], Optional[Exception]]:
    """Events of the relay, and the error if the relay could not be read to the end."""
    # The key is dedicated to this blob: author and kind are enough, and some relays
    # handle an empty "#d" filter badly. verify_event() checks the d tag.
    flt = {"authors": [pubkey], "kinds": [KIND], "limit": 5}
    out: List[dict] = []
    try:
        async with _connect(url) as ws:
            await ws.send(json.dumps(["REQ", "sk", flt]))
            while True:
                msg = json.loads(await asyncio.wait_for(ws.recv(), TIMEOUT))
                if msg[0] == "EVENT" and len(msg) >= 3:
                    out.append(msg[2])
                elif msg[0] in ("EOSE", "CLOSED"):
                    await ws.send(json.dumps(["CLOSE", "sk"]))
                    return out, None
    except Exception as exc:
        logger.info("relay %s: query failed: %r", url, exc)
        return out, exc


def _describe_error(exc: Exception) -> str:
    import ssl
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"certificate verification failed: {exc.verify_message or exc}"
    return str(exc) or type(exc).__name__


# ------------------------------------------------------------ public API

async def put_async(secret: bytes, blob: bytes, relays: Iterable[str],
                    created_at: Optional[int] = None) -> Published:
    """Publish the blob; returns the relays that accepted it and the event. Raises ValueError
    if the blob is larger than MAX_SYNC_BLOB."""
    if len(blob) > MAX_SYNC_BLOB:
        raise ValueError(f"store too large to sync: {len(blob)} bytes, at most {MAX_SYNC_BLOB}")
    sk = slot_key(secret)
    pk = public_key_hex(sk)
    ev = sign_event(sk, nip44_encrypt_bytes(conversation_key(sk, pk), blob), created_at)
    relays = list(relays)
    results = await asyncio.gather(*(_publish(r, ev) for r in relays))
    return Published([r for r, ok in zip(relays, results) if ok], ev["id"], pk)


async def get_async(secret: bytes, relays: Iterable[str]) -> Optional[Fetched]:
    """Newest blob that verifies and decrypts, with its event; None if no relay has one.
    Raises ConnectionError if no relay could be read: "no copy" would then be a guess, and
    publishing on that guess could replace a newer copy."""
    sk = slot_key(secret)
    pk = public_key_hex(sk)
    relays = list(relays)
    results = await asyncio.gather(*(_query(r, pk) for r in relays))
    errors = [exc for _, exc in results if exc is not None]
    if relays and len(errors) == len(relays) and not any(events for events, _ in results):
        raise ConnectionError(f"no relay could be read ({_describe_error(errors[0])})")
    found = {}  # event id -> (event, relays that returned it)
    for relay, (events, _) in zip(relays, results):
        for ev in events:
            if verify_event(ev, pk):
                found.setdefault(ev["id"], (ev, []))[1].append(relay)
    conv_key = conversation_key(sk, pk)
    # newest first; on equal times relays keep the lowest id (NIP-01)
    for ev, sources in sorted(found.values(), key=lambda f: (-f[0]["created_at"], f[0]["id"])):
        try:
            return Fetched(nip44_decrypt_bytes(conv_key, ev["content"]), ev["created_at"], ev["id"], pk, sources)
        except ValueError as exc:
            logger.warning("sync event %s cannot be decrypted: %s", ev["id"], exc)
    return None


def put(secret: bytes, blob: bytes, relays: Iterable[str], created_at: Optional[int] = None) -> Published:
    return asyncio.run(put_async(secret, blob, list(relays), created_at))


def get(secret: bytes, relays: Iterable[str]) -> Optional[Fetched]:
    return asyncio.run(get_async(secret, list(relays)))
