"""Length-prefixed message framing.

Browsers frame native messages with a 32-bit length in native byte order. The
agent socket uses the same layout, fixed to little-endian, so the shim only has
to re-frame when it runs on a big-endian host.
"""

import json
import struct
from typing import BinaryIO, Optional

from .constants import MAX_MESSAGE_SIZE

NATIVE_HEADER = struct.Struct("=I")
SOCKET_HEADER = struct.Struct("<I")


class FrameError(Exception):
    pass


def _read_exact(stream: BinaryIO, size: int) -> Optional[bytes]:
    data = b""
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            if data:
                raise FrameError("truncated frame")
            return None
        data += chunk
    return data


def read_frame(stream: BinaryIO, header: struct.Struct = NATIVE_HEADER) -> Optional[bytes]:
    """Read one frame. Returns None on a clean end of stream."""
    raw_len = _read_exact(stream, header.size)
    if raw_len is None:
        return None
    (length,) = header.unpack(raw_len)
    if length > MAX_MESSAGE_SIZE:
        raise FrameError(f"frame of {length} bytes exceeds the {MAX_MESSAGE_SIZE} byte limit")
    payload = _read_exact(stream, length)
    if payload is None:
        raise FrameError("truncated frame")
    return payload


def write_frame(stream: BinaryIO, payload: bytes, header: struct.Struct = NATIVE_HEADER) -> None:
    if len(payload) > MAX_MESSAGE_SIZE:
        raise FrameError("outgoing frame too large")
    stream.write(header.pack(len(payload)) + payload)
    stream.flush()


def encode_json(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def decode_json(payload: bytes):
    obj = json.loads(payload.decode("utf-8"))
    if not isinstance(obj, dict):
        raise FrameError("message is not a JSON object")
    return obj
