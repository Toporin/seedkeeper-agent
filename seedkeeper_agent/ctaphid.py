"""CTAPHID framing (FIDO CTAP 2.1, section 11.2): 64-byte HID reports, split into an
initialization packet and continuation packets, on 4-byte channels.

Ported from fido2-hid-bridge (Bryan Jacobs, MIT license), which relays a virtual USB-HID
FIDO device to a PC/SC authenticator.
"""

import time
from dataclasses import dataclass
from typing import Dict, List, Optional

PACKET_SIZE = 64
INIT_DATA = PACKET_SIZE - 7
CONT_DATA = PACKET_SIZE - 5
MAX_MESSAGE = INIT_DATA + 128 * CONT_DATA  # 7609 bytes

BROADCAST_CID = b"\xff\xff\xff\xff"

# commands
PING = 0x01
MSG = 0x03
LOCK = 0x04
INIT = 0x06
WINK = 0x08
CBOR = 0x10
CANCEL = 0x11
KEEPALIVE = 0x3B
ERROR = 0x3F

# CTAPHID_ERROR codes
ERR_INVALID_CMD = 0x01
ERR_INVALID_PAR = 0x02
ERR_INVALID_LEN = 0x03
ERR_INVALID_SEQ = 0x04
ERR_MSG_TIMEOUT = 0x05
ERR_CHANNEL_BUSY = 0x06
ERR_INVALID_CHANNEL = 0x0B
ERR_OTHER = 0x7F

# KEEPALIVE status
STATUS_PROCESSING = 0x01
STATUS_UPNEEDED = 0x02

# INIT capabilities
CAPABILITY_WINK = 0x01
CAPABILITY_CBOR = 0x04
CAPABILITY_NMSG = 0x08

# FIDO usage page 0xF1D0, usage CTAPHID, 64-byte input and output reports, no report ID
REPORT_DESCRIPTOR = bytes([
    0x06, 0xD0, 0xF1,  # Usage Page (FIDO)
    0x09, 0x01,  # Usage (CTAPHID)
    0xA1, 0x01,  # Collection (Application)
    0x09, 0x20,  # Usage (Data In)
    0x15, 0x00,  # Logical Minimum (0)
    0x26, 0xFF, 0x00,  # Logical Maximum (255)
    0x75, 0x08,  # Report Size (8)
    0x95, 0x40,  # Report Count (64)
    0x81, 0x02,  # Input (Data, Variable, Absolute)
    0x09, 0x21,  # Usage (Data Out)
    0x15, 0x00,  # Logical Minimum (0)
    0x26, 0xFF, 0x00,  # Logical Maximum (255)
    0x75, 0x08,  # Report Size (8)
    0x95, 0x40,  # Report Count (64)
    0x91, 0x02,  # Output (Data, Variable, Absolute)
    0xC0,  # End Collection
])


class FramingError(Exception):
    def __init__(self, cid: bytes, code: int):
        super().__init__(f"CTAPHID error {code:#04x}")
        self.cid = cid
        self.code = code


@dataclass
class Message:
    cid: bytes
    cmd: int
    data: bytes


def encode(cid: bytes, cmd: int, data: bytes) -> List[bytes]:
    """Split a response into 64-byte reports."""
    packets = [cid + bytes([0x80 | cmd, len(data) >> 8, len(data) & 0xFF]) + data[:INIT_DATA]]
    offset, seq = INIT_DATA, 0
    while offset < len(data):
        packets.append(cid + bytes([seq]) + data[offset:offset + CONT_DATA])
        offset += CONT_DATA
        seq += 1
    return [p.ljust(PACKET_SIZE, b"\0") for p in packets]


def error(cid: bytes, code: int) -> List[bytes]:
    return encode(cid, ERROR, bytes([code]))


@dataclass
class _Partial:
    cmd: int
    length: int
    data: bytes
    seq: int
    last: float


class Assembler:
    """Collects the packets of the host's requests. Only one request is assembled at a time;
    packets of another channel meanwhile are refused with CHANNEL_BUSY."""

    TIMEOUT = 0.5  # seconds between two packets of a request

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._partial: Dict[bytes, _Partial] = {}

    def reset(self) -> None:
        self._partial.clear()

    def feed(self, packet: bytes) -> Optional[Message]:
        """A complete request, or None if more packets are needed. Raises FramingError."""
        if len(packet) < 7:
            raise FramingError(BROADCAST_CID, ERR_INVALID_LEN)
        packet = packet[:PACKET_SIZE].ljust(PACKET_SIZE, b"\0")
        cid, now = packet[:4], self._clock()
        for key in [k for k, p in self._partial.items() if now - p.last > self.TIMEOUT]:
            del self._partial[key]
        if packet[4] & 0x80:
            cmd = packet[4] & 0x7F
            length = (packet[5] << 8) | packet[6]
            if cid not in self._partial and self._partial and cmd != INIT:
                raise FramingError(cid, ERR_CHANNEL_BUSY)
            if length > MAX_MESSAGE:
                self._partial.pop(cid, None)
                raise FramingError(cid, ERR_INVALID_LEN)
            data = packet[7:7 + length]
            if len(data) == length:
                self._partial.pop(cid, None)
                return Message(cid, cmd, data)
            self._partial[cid] = _Partial(cmd, length, data, -1, now)
            return None
        partial = self._partial.get(cid)
        if partial is None:
            return None  # continuation of nothing: ignored, as the spec allows
        if packet[4] != partial.seq + 1:
            del self._partial[cid]
            raise FramingError(cid, ERR_INVALID_SEQ)
        partial.seq = packet[4]
        partial.last = now
        partial.data += packet[5:5 + partial.length - len(partial.data)]
        if len(partial.data) < partial.length:
            return None
        del self._partial[cid]
        return Message(cid, partial.cmd, partial.data)

