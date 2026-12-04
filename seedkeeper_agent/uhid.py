"""Virtual HID device through the Linux UHID interface (/dev/uhid, linux/uhid.h).

Writing a UHID_CREATE2 event creates the device (and its /dev/hidrawN node); the kernel
then sends UHID_OUTPUT events with the reports written by programs to the hidraw node, and
UHID_INPUT2 events written here are read by them.
"""

import errno
import logging
import os
import select
import struct
import threading
from typing import Callable, Optional

logger = logging.getLogger(__name__)

UHID_PATH = "/dev/uhid"

UHID_DESTROY = 1
UHID_START = 2
UHID_STOP = 3
UHID_OPEN = 4
UHID_CLOSE = 5
UHID_OUTPUT = 6
UHID_GET_REPORT = 9
UHID_GET_REPORT_REPLY = 10
UHID_CREATE2 = 11
UHID_INPUT2 = 12
UHID_SET_REPORT = 13
UHID_SET_REPORT_REPLY = 14

UHID_DATA_MAX = 4096
EVENT_SIZE = 4 + 4372  # struct uhid_event: type + its largest member (uhid_create2_req)
BUS_USB = 0x03


def accessible(path: str = UHID_PATH) -> bool:
    return os.access(path, os.R_OK | os.W_OK)


def create2_event(name: str, vendor: int, product: int, descriptor: bytes, bus: int = BUS_USB,
                  version: int = 0, phys: str = "", uniq: str = "") -> bytes:
    event = struct.pack("<I128s64s64sHHIIII", UHID_CREATE2, name.encode()[:127], phys.encode()[:63],
                        uniq.encode()[:63], len(descriptor), bus, vendor, product, version, 0)
    return (event + descriptor).ljust(EVENT_SIZE, b"\0")


def input2_event(report: bytes) -> bytes:
    return struct.pack("<IH", UHID_INPUT2, len(report)) + report


class UhidDevice:
    """One virtual device. `on_output(report)` is called from the reader thread with each
    report written by a program; `on_close()` when the last program closes the device."""

    def __init__(self, name: str, vendor: int, product: int, descriptor: bytes,
                 on_output: Callable[[bytes], None], on_close: Callable[[], None] = lambda: None,
                 fd: Optional[int] = None):
        self._fd = fd if fd is not None else os.open(UHID_PATH, os.O_RDWR | os.O_CLOEXEC)
        self._write_lock = threading.Lock()
        self._stop = threading.Event()
        self.on_output = on_output
        self.on_close = on_close
        self._write(create2_event(name, vendor, product, descriptor))
        self._thread = threading.Thread(target=self._read_loop, name="uhid", daemon=True)
        self._thread.start()

    def _write(self, event: bytes) -> None:
        with self._write_lock:
            os.write(self._fd, event)

    def send(self, report: bytes) -> None:
        try:
            self._write(input2_event(report))
        except OSError as exc:
            if not self._stop.is_set():
                logger.warning("uhid: cannot send a report: %s", exc)

    def _read_loop(self) -> None:
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([self._fd], [], [], 0.2)
                if not ready:
                    continue
                event = os.read(self._fd, EVENT_SIZE)
            except OSError as exc:
                if exc.errno in (errno.EINTR, errno.EAGAIN):
                    continue
                if not self._stop.is_set():
                    logger.error("uhid: read failed: %s", exc)
                return
            if len(event) < 4:
                continue
            try:
                self._dispatch(event)
            except Exception:
                logger.exception("uhid: event handling failed")

    def _dispatch(self, event: bytes) -> None:
        (kind,) = struct.unpack_from("<I", event)
        if kind == UHID_OUTPUT:
            data = event[4:4 + UHID_DATA_MAX]
            (size,) = struct.unpack_from("<H", event, 4 + UHID_DATA_MAX) if len(event) >= 4102 else (len(data),)
            self.on_output(bytes(data[:size]))
        elif kind == UHID_CLOSE:
            self.on_close()
        elif kind == UHID_GET_REPORT:
            # no feature reports: answer with an error rather than letting the caller time out
            (req_id,) = struct.unpack_from("<I", event, 4)
            self._write(struct.pack("<IIHH", UHID_GET_REPORT_REPLY, req_id, errno.EIO, 0).ljust(EVENT_SIZE, b"\0"))
        elif kind == UHID_SET_REPORT:
            (req_id,) = struct.unpack_from("<I", event, 4)
            self._write(struct.pack("<IIH", UHID_SET_REPORT_REPLY, req_id, errno.EIO).ljust(EVENT_SIZE, b"\0"))

    def destroy(self) -> None:
        if self._stop.is_set():
            return
        self._stop.set()
        try:
            self._write(struct.pack("<I", UHID_DESTROY).ljust(EVENT_SIZE, b"\0"))
        except OSError:
            pass
        self._thread.join(timeout=2)
        try:
            os.close(self._fd)
        except OSError:
            pass
