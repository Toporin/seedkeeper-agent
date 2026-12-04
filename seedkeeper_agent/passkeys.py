"""Passkeys of a Seedkeeper Pro (FIDO2 applet) for browsers on Linux.

Chrome on Linux only talks to FIDO security keys over USB HID. While a card with the FIDO2
applet is inserted, the bridge creates a virtual FIDO HID device (/dev/uhid, see uhid.py) and
relays its CTAPHID requests to the applet over PC/SC, like fido2-hid-bridge (Bryan Jacobs,
MIT license) from which it is ported. Windows and macOS talk to the card themselves: the
bridge only runs on Linux.

Differences with fido2-hid-bridge:
- The card has no logical channels, and selecting the FIDO applet logs the Seedkeeper applet
  out. The bridge shares the agent's card connection: it keeps the FIDO applet selected during
  a passkey ceremony (card.fido_hold), then the card backend selects the Seedkeeper applet
  again and logs back in with the PIN it keeps for this (card.keep_pin).
- getInfo is read when the card is inserted and answered from memory, so the browser's probes
  do not switch applets.
- The applet has no button: the agent asks the user to confirm each passkey creation and
  sign-in (user presence) in its own window, and reports "waiting for touch" meanwhile.
"""

import logging
import os
import struct
import sys
import threading
import time
from typing import Callable, Optional, Tuple

from . import ctaphid
from .card import CardBackend, CardError, CardNotPresent
from .ui import UserInterface

logger = logging.getLogger(__name__)
audit = logging.getLogger("seedkeeper_agent.audit")

DEVICE_NAME = "Seedkeeper passkeys (virtual FIDO device)"
VENDOR_ID = 0x9999  # as fido2-hid-bridge: browsers find FIDO devices by their HID usage page
PRODUCT_ID = 0x9999

# CTAP2 commands
CTAP_MAKE_CREDENTIAL = 0x01
CTAP_GET_ASSERTION = 0x02
CTAP_GET_INFO = 0x04
CTAP_RESET = 0x07
CTAP_GET_NEXT_ASSERTION = 0x08
CTAP_SELECTION = 0x0B

# CTAP2 status codes
CTAP_OK = 0x00
CTAP_ERR_INVALID_LENGTH = 0x03
CTAP_ERR_OPERATION_DENIED = 0x27
CTAP_ERR_KEEPALIVE_CANCEL = 0x2D
CTAP_ERR_USER_ACTION_TIMEOUT = 0x2F
CTAP_ERR_OTHER = 0x7F

# U2F (CTAP1)
U2F_REGISTER = 0x01
U2F_AUTHENTICATE = 0x02
U2F_ENFORCE_PRESENCE = 0x03
SW_OK = 0x9000
SW_CONDITIONS_NOT_SATISFIED = 0x6985  # "touch the key", the host tries again
SW_WRONG_LENGTH = 0x6700
SW_UNKNOWN = 0x6F00

PROMPT_OK, PROMPT_DENIED, PROMPT_CANCELLED, PROMPT_TIMEOUT = range(4)


def platform_supported() -> bool:
    return sys.platform.startswith("linux")


# ------------------------------------------------------------------------ CBOR

class CborError(ValueError):
    pass


def cbor_decode(data: bytes):
    """Minimal CBOR decoder (RFC 8949), enough to read the RP and user of a request."""
    value, _ = _cbor_item(data, 0, 0)
    return value


def _cbor_item(data: bytes, pos: int, depth: int):
    if depth > 16 or pos >= len(data):
        raise CborError("truncated or too deep")
    major, info = data[pos] >> 5, data[pos] & 0x1F
    pos += 1
    if info < 24:
        arg = info
    elif info <= 27:
        size = 1 << (info - 24)
        if pos + size > len(data):
            raise CborError("truncated")
        arg = int.from_bytes(data[pos:pos + size], "big")
        pos += size
    else:
        raise CborError("indefinite lengths are not used by CTAP2")
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if pos + arg > len(data):
            raise CborError("truncated")
        raw = data[pos:pos + arg]
        return (bytes(raw) if major == 2 else raw.decode("utf-8", "replace")), pos + arg
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = _cbor_item(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 5:
        result = {}
        for _ in range(arg):
            key, pos = _cbor_item(data, pos, depth + 1)
            value, pos = _cbor_item(data, pos, depth + 1)
            if isinstance(key, (int, str)):
                result[key] = value
        return result, pos
    if major == 6:
        return _cbor_item(data, pos, depth + 1)  # tag: its content
    return {20: False, 21: True, 22: None}.get(info, None), pos


def describe_request(cmd: int, params: bytes) -> Optional[Tuple[str, str, bool]]:
    """(title, text, warning) of the confirmation a CTAP2 request needs, or None if it does not
    need user presence. A request that cannot be decoded still needs it."""
    try:
        request = cbor_decode(params) if params else {}
        if not isinstance(request, dict):
            request = {}
    except CborError:
        request = {}

    def text(value) -> str:
        return value.strip() if isinstance(value, str) else ""

    if cmd == CTAP_MAKE_CREDENTIAL:
        rp = request.get(2) if isinstance(request.get(2), dict) else {}
        user = request.get(3) if isinstance(request.get(3), dict) else {}
        site = text(rp.get("id")) or "A website"
        account = text(user.get("name")) or text(user.get("displayName"))
        return ("Create a passkey",
                f"{site} wants to create a passkey on your Seedkeeper card"
                + (f" for the account '{account}'." if account else "."), False)
    if cmd == CTAP_GET_ASSERTION:
        options = request.get(5) if isinstance(request.get(5), dict) else {}
        if options.get("up") is False:
            return None  # silent check of which credentials exist: no signature counted as consent
        site = text(request.get(1)) or "A website"
        return "Sign in with a passkey", f"{site} wants to sign you in with a passkey of your Seedkeeper card.", False
    if cmd == CTAP_RESET:
        return ("Reset passkeys",
                "The browser wants to reset the FIDO2 applet of your Seedkeeper card.\n"
                "This deletes ALL the passkeys stored on the card, for good. "
                "The passwords and secrets of the Seedkeeper applet are not affected.", True)
    return None


# ------------------------------------------------------------------ APDU helpers

def parse_apdu(apdu: bytes) -> Tuple[int, int, int, int, bytes]:
    """(cla, ins, p1, p2, data) of a short or extended command APDU."""
    if len(apdu) < 4:
        raise ValueError("APDU too short")
    cla, ins, p1, p2 = apdu[:4]
    body = apdu[4:]
    if len(body) <= 1:
        return cla, ins, p1, p2, b""  # no data, maybe Le
    if body[0] == 0 and len(body) >= 3:  # extended length
        if len(body) == 3:
            return cla, ins, p1, p2, b""
        length = (body[1] << 8) | body[2]
        data = body[3:3 + length]
    else:
        length = body[0]
        data = body[1:1 + length]
    if len(data) != length:
        raise ValueError("APDU length mismatch")
    return cla, ins, p1, p2, bytes(data)


class FidoApplet:
    """CTAP over ISO 7816 (NFCCTAP_MSG, CTAP 2.1 section 11.3) through the card backend."""

    CHUNK = 255

    def __init__(self, card: CardBackend):
        self.card = card

    def _collect(self, data: bytes, sw: int, cla: int) -> Tuple[bytes, int]:
        while sw >> 8 == 0x61:  # more data: GET RESPONSE
            more, sw = self.card.fido_transmit(bytes([cla, 0xC0, 0x00, 0x00, sw & 0xFF]))
            data += more
        return data, sw

    def ctap2(self, request: bytes) -> bytes:
        """Command byte + CBOR parameters -> status byte + CBOR response."""
        chunks = [request[i:i + self.CHUNK] for i in range(0, len(request), self.CHUNK)]
        for i, chunk in enumerate(chunks):
            last = i == len(chunks) - 1
            apdu = bytes([0x80 if last else 0x90, 0x10, 0x00, 0x00, len(chunk)]) + chunk
            data, sw = self.card.fido_transmit(apdu + (b"\x00" if last else b""))
            if not last and sw != SW_OK:
                raise CardError(f"FIDO applet refused a chained command: {sw:#06x}")
        data, sw = self._collect(data, sw, 0x80)
        if sw != SW_OK:
            raise CardError(f"FIDO applet error {sw:#06x}")
        return data

    def u2f(self, cla: int, ins: int, p1: int, p2: int, data: bytes) -> bytes:
        """U2F request -> response data + status word."""
        if not data:
            apdu = bytes([cla, ins, p1, p2, 0x00])
        elif len(data) <= 255:
            apdu = bytes([cla, ins, p1, p2, len(data)]) + data + b"\x00"
        else:
            apdu = bytes([cla, ins, p1, p2, 0x00]) + struct.pack(">H", len(data)) + data + b"\x00\x00"
        response, sw = self.card.fido_transmit(apdu)
        response, sw = self._collect(response, sw, 0x00)
        return response + struct.pack(">H", sw)


class _Keepalive:
    """Sends CTAPHID_KEEPALIVE every 100 ms while a request is processed."""

    def __init__(self, send: Callable[[bytes], None], cid: bytes):
        self.status = ctaphid.STATUS_PROCESSING
        self._send, self._cid = send, cid
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="ctaphid-keepalive", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(0.1):
            for packet in ctaphid.encode(self._cid, ctaphid.KEEPALIVE, bytes([self.status])):
                self._send(packet)

    def stop(self) -> None:
        self._stop.set()
        self._thread.join()


# ------------------------------------------------------------------------ bridge

class PasskeyBridge:
    IDLE_RELEASE = 3.0  # seconds after a passkey request before the Seedkeeper applet is selected again
    PROMPT_TIMEOUT = 60.0
    U2F_APPROVAL_LIFETIME = 10.0
    U2F_DENIAL_LIFETIME = 30.0
    TICK = 0.5

    def __init__(self, card: CardBackend, ui: UserInterface,
                 device_factory: Optional[Callable] = None, clock: Callable[[], float] = time.monotonic):
        self.card = card
        self.ui = ui
        self.applet = FidoApplet(card)
        self._clock = clock
        self._device_factory = device_factory or self._uhid_device
        self._device = None
        self._lock = threading.RLock()  # bridge state (not the card)
        self._assembler = ctaphid.Assembler(clock)
        self._channels = set()
        self._next_channel = None  # tests: fixed channel id
        self._busy: Optional[bytes] = None  # channel of the request in progress
        self._cancel = threading.Event()  # CTAPHID_CANCEL or card removed during that request
        self._prompt_cancel: Optional[threading.Event] = None
        self._probed = False  # the inserted card was checked for a FIDO applet
        self._info: Optional[bytes] = None  # getInfo response of the inserted card
        self._info_stale = False
        self._capabilities = 0
        self._last_request = -1e9
        self._u2f_approved = {}  # application parameter -> expiry time
        self._u2f_denied = {}
        self._u2f_prompting = set()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @staticmethod
    def _uhid_device(on_output, on_close):
        from .uhid import UhidDevice
        return UhidDevice(DEVICE_NAME, VENDOR_ID, PRODUCT_ID, ctaphid.REPORT_DESCRIPTOR, on_output, on_close)

    # -------------------------------------------------------------- lifecycle

    def start(self) -> None:
        self.card.keep_pin = True
        self._thread = threading.Thread(target=self._run, name="passkey-bridge", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
        self._remove_device()
        try:
            self.card.fido_release(force=True)
        except CardError:
            pass

    def _run(self) -> None:
        while not self._stop.wait(self.TICK):
            try:
                self.tick()
            except Exception:
                logger.exception("passkey bridge failed")

    def tick(self) -> None:
        """Card insertion and removal, and the end of passkey ceremonies."""
        present = self.card.is_present()
        if not present:
            if self._probed or self._device is not None:
                self._remove_device()
                with self._lock:
                    self._probed, self._info = False, None
            return
        if not self._probed:
            self._probe()
        with self._lock:
            idle = self._busy is None and self._clock() - self._last_request > self.IDLE_RELEASE
        if idle:
            try:
                self.card.fido_release()
            except CardError as exc:
                logger.warning("cannot select the Seedkeeper applet again: %s", exc)

    def _probe(self) -> None:
        """Read the FIDO applet's getInfo once per insertion, then create the device."""
        try:
            self.card.fido_select()
            info = None
            try:
                info = self.applet.ctap2(bytes([CTAP_GET_INFO]))
            except CardError as exc:
                logger.info("FIDO applet without CTAP2 (%s): U2F only", exc)
        except CardNotPresent:
            return
        except CardError as exc:
            logger.info("passkeys: %s", exc)
            self._probed = True
            return
        finally:
            try:
                self.card.fido_release(force=True)
            except CardError as exc:
                logger.warning("cannot select the Seedkeeper applet again: %s", exc)
        with self._lock:
            self._probed = True
            self._info = info if info and info[0] == CTAP_OK else None
            self._info_stale = False
            self._capabilities = ctaphid.CAPABILITY_CBOR if self._info else 0
        try:
            self._device = self._device_factory(self.on_report, self.on_device_closed)
            logger.info("passkeys: virtual FIDO device created for the card")
        except OSError as exc:
            logger.error("passkeys: cannot create the virtual FIDO device: %s", exc)

    def _remove_device(self) -> None:
        with self._lock:
            device, self._device = self._device, None
            self._channels.clear()
            self._assembler.reset()
            self._cancel_request()
        if device is not None:
            device.destroy()
            logger.info("passkeys: virtual FIDO device removed")

    # ---------------------------------------------------------------- CTAPHID

    def _send(self, packets) -> None:
        device = self._device
        if device is not None:
            for packet in packets:
                device.send(packet)

    def _cancel_request(self) -> None:
        self._cancel.set()
        if self._prompt_cancel is not None:
            self._prompt_cancel.set()

    def on_device_closed(self) -> None:
        with self._lock:
            if self._busy is not None:
                self._cancel_request()

    def on_report(self, report: bytes) -> None:
        """A report written by the browser (uhid reader thread)."""
        if len(report) == ctaphid.PACKET_SIZE + 1:
            report = report[1:]  # report number 0
        try:
            message = self._assembler.feed(report)
        except ctaphid.FramingError as exc:
            self._send(ctaphid.error(exc.cid, exc.code))
            return
        if message is not None:
            self._dispatch(message)

    def _new_channel(self) -> bytes:
        while True:
            cid = self._next_channel or os.urandom(4)
            self._next_channel = None
            if cid not in (b"\0\0\0\0", ctaphid.BROADCAST_CID) and cid not in self._channels:
                return cid

    def _dispatch(self, message: ctaphid.Message) -> None:
        cid, cmd, data = message.cid, message.cmd, message.data
        with self._lock:
            if cmd == ctaphid.INIT:
                if len(data) != 8:
                    self._send(ctaphid.error(cid, ctaphid.ERR_INVALID_LEN))
                    return
                if cid == ctaphid.BROADCAST_CID:
                    new = self._new_channel()
                    self._channels.add(new)
                else:
                    if self._busy == cid:
                        self._cancel_request()
                    new = cid
                self._send(ctaphid.encode(cid, ctaphid.INIT,
                                          data + new + bytes([2, 1, 0, 0, self._capabilities])))
                return
            if cid not in self._channels:
                self._send(ctaphid.error(cid, ctaphid.ERR_INVALID_CHANNEL))
                return
            if cmd == ctaphid.CANCEL:
                if self._busy == cid:
                    self._cancel_request()
                return
            if cmd == ctaphid.PING:
                self._send(ctaphid.encode(cid, cmd, data))
                return
            if cmd == ctaphid.WINK:
                self._send(ctaphid.encode(cid, cmd, b""))
                return
            if cmd not in (ctaphid.CBOR, ctaphid.MSG) or (cmd == ctaphid.CBOR and not self._capabilities):
                self._send(ctaphid.error(cid, ctaphid.ERR_INVALID_CMD))
                return
            if self._busy is not None:
                self._send(ctaphid.error(cid, ctaphid.ERR_CHANNEL_BUSY))
                return
            self._busy = cid
            self._cancel.clear()
        threading.Thread(target=self._process, args=(message,), name="passkey-request", daemon=True).start()

    def _process(self, message: ctaphid.Message) -> None:
        keepalive = _Keepalive(lambda p: self._send([p]), message.cid)
        try:
            if message.cmd == ctaphid.CBOR:
                response = self._cbor(message.data, keepalive)
            else:
                response = self._u2f(message.data)
        except Exception as exc:
            if not isinstance(exc, CardError):
                logger.exception("passkey request failed")
            else:
                logger.warning("passkey request failed: %s", exc)
            response = bytes([CTAP_ERR_OTHER]) if message.cmd == ctaphid.CBOR else struct.pack(">H", SW_UNKNOWN)
        finally:
            keepalive.stop()
            # keep the FIDO applet selected a little, for the next request of the same ceremony
            self.card.fido_hold(self.IDLE_RELEASE)
            with self._lock:
                self._last_request = self._clock()
        with self._lock:
            self._busy = None
            if message.cid in self._channels:
                self._send(ctaphid.encode(message.cid, message.cmd, response))

    # ------------------------------------------------------------------ CTAP2

    def _cbor(self, request: bytes, keepalive: _Keepalive) -> bytes:
        if not request:
            return bytes([CTAP_ERR_INVALID_LENGTH])
        cmd = request[0]
        with self._lock:
            if cmd == CTAP_GET_INFO and self._info is not None and not self._info_stale:
                return self._info
        if cmd == CTAP_SELECTION:
            # the browser asks which of several keys to use: answered here, without the card
            keepalive.status = ctaphid.STATUS_UPNEEDED
            result = self._ask("Use the Seedkeeper card", "The browser asks which security key to use. "
                                                          "Use the Seedkeeper card?", False)
            return bytes([_ctap_status(result)])
        confirmation = describe_request(cmd, request[1:])
        self.card.fido_hold(None)  # the applet's PIN token must survive the confirmation
        if confirmation is not None:
            keepalive.status = ctaphid.STATUS_UPNEEDED
            result = self._ask(*confirmation)
            audit.info("passkeys: %s: %s", confirmation[0].lower(),
                       {PROMPT_OK: "allowed", PROMPT_DENIED: "denied", PROMPT_CANCELLED: "cancelled",
                        PROMPT_TIMEOUT: "timed out"}[result])
            if result != PROMPT_OK:
                return bytes([_ctap_status(result)])
            keepalive.status = ctaphid.STATUS_PROCESSING
        response = self.applet.ctap2(request)
        with self._lock:
            if cmd == CTAP_GET_INFO:
                if response[:1] == bytes([CTAP_OK]):
                    self._info, self._info_stale = response, False
            elif cmd not in (CTAP_GET_ASSERTION, CTAP_GET_NEXT_ASSERTION):
                self._info_stale = True  # e.g. a PIN was set, or a passkey created or deleted
        return response

    def _ask(self, title: str, text: str, warning: bool) -> int:
        with self._lock:
            if self._cancel.is_set():
                return PROMPT_CANCELLED
            cancel = self._prompt_cancel = threading.Event()
        timed_out = threading.Event()

        def expire():
            timed_out.set()
            cancel.set()
        timer = threading.Timer(self.PROMPT_TIMEOUT, expire)
        timer.daemon = True
        timer.start()
        try:
            accepted, _ = self.ui.confirm(title, text, warning=warning, cancel=cancel)
        finally:
            timer.cancel()
            with self._lock:
                self._prompt_cancel = None
        if self._cancel.is_set():
            return PROMPT_CANCELLED
        if timed_out.is_set():
            return PROMPT_TIMEOUT
        return PROMPT_OK if accepted else PROMPT_DENIED

    # -------------------------------------------------------------------- U2F

    def _u2f(self, apdu: bytes) -> bytes:
        try:
            cla, ins, p1, p2, data = parse_apdu(apdu)
        except ValueError:
            return struct.pack(">H", SW_WRONG_LENGTH)
        if ins == U2F_REGISTER or (ins == U2F_AUTHENTICATE and p1 == U2F_ENFORCE_PRESENCE):
            # U2F has no keepalive: like a key waiting for a touch, answer "conditions not
            # satisfied" until the user confirms; the browser repeats the request meanwhile.
            application = data[32:64]
            now = self._clock()
            with self._lock:
                approved = self._u2f_approved.get(application, 0) > now
                if approved:
                    del self._u2f_approved[application]
                elif self._u2f_denied.get(application, 0) <= now and application not in self._u2f_prompting:
                    self._u2f_prompting.add(application)
                    threading.Thread(target=self._u2f_prompt, args=(ins, application), daemon=True).start()
            if not approved:
                return struct.pack(">H", SW_CONDITIONS_NOT_SATISFIED)
        self.card.fido_hold(None)
        return self.applet.u2f(cla, ins, p1, p2, data)

    def _u2f_prompt(self, ins: int, application: bytes) -> None:
        try:
            if ins == U2F_REGISTER:
                title, text = "Register a security key", "A website wants to register your Seedkeeper card " \
                                                         "as a security key (U2F)."
            else:
                title, text = "Sign in with a security key", "A website wants to sign you in with your " \
                                                             "Seedkeeper card as a security key (U2F)."
            result = self._ask(title, text, False)
            audit.info("passkeys: %s (U2F): %s", title.lower(), "allowed" if result == PROMPT_OK else "refused")
            with self._lock:
                if result == PROMPT_OK:
                    self._u2f_approved[application] = self._clock() + self.U2F_APPROVAL_LIFETIME
                else:
                    self._u2f_denied[application] = self._clock() + self.U2F_DENIAL_LIFETIME
        finally:
            with self._lock:
                self._u2f_prompting.discard(application)


def _ctap_status(result: int) -> int:
    return {PROMPT_OK: CTAP_OK, PROMPT_DENIED: CTAP_ERR_OPERATION_DENIED,
            PROMPT_CANCELLED: CTAP_ERR_KEEPALIVE_CANCEL, PROMPT_TIMEOUT: CTAP_ERR_USER_ACTION_TIMEOUT}[result]


def start_bridge(card: CardBackend, ui: UserInterface, enabled: bool) -> Optional[PasskeyBridge]:
    """The bridge, started, if this platform needs it and can run it; otherwise None."""
    if not enabled or not platform_supported() or not card.supports_fido:
        return None
    from .uhid import UHID_PATH, accessible
    if not accessible():
        logger.info("passkeys: %s is not accessible, so browsers cannot use the card's passkeys. "
                    "Run 'seedkeeper-agent passkeys-setup' for the one-time setup.", UHID_PATH)
        return None
    bridge = PasskeyBridge(card, ui)
    bridge.start()
    logger.info("passkeys: bridge started")
    return bridge


# ------------------------------------------------------------------ one-time setup

UDEV_RULE_PATH = "/etc/udev/rules.d/70-seedkeeper-uhid.rules"
UDEV_RULE = """\
# Seedkeeper Agent: let the user logged in at the seat create the virtual FIDO device through
# which browsers use the passkeys of a Seedkeeper Pro card (seedkeeper_agent/passkeys.py).
KERNEL=="uhid", SUBSYSTEM=="misc", TAG+="uaccess", OPTIONS+="static_node=uhid"
"""
UDEV_APPLY = [["udevadm", "control", "--reload-rules"], ["modprobe", "uhid"],
              ["udevadm", "trigger", "--action=change", "--sysname-match=uhid"]]


def setup_udev_rule(write: bool = False) -> int:
    """Print, or write (as root), the udev rule giving the logged-in user access to /dev/uhid."""
    import subprocess
    from .uhid import UHID_PATH, accessible
    if not platform_supported():
        print("Only needed on Linux: on Windows and macOS, browsers use the card's passkeys directly.")
        return 0
    if not write:
        state = "already accessible" if accessible() else "not accessible yet"
        print(f"{UHID_PATH} is {state} to this user.\n\n"
              "The agent creates a virtual FIDO device through /dev/uhid so that browsers can use the\n"
              "passkeys of a Seedkeeper Pro card. This udev rule gives the user logged in at the computer\n"
              "access to it. Note that a program with this access can also create other virtual input\n"
              f"devices (e.g. a keyboard).\n\n{UDEV_RULE_PATH}:\n{UDEV_RULE}\n"
              "To install it:\n"
              f"  sudo {sys.executable} -m seedkeeper_agent passkeys-setup --write\n"
              "Then restart the agent.")
        return 0
    if os.geteuid() != 0:
        print("--write needs root: run it with sudo.", file=sys.stderr)
        return 2
    with open(UDEV_RULE_PATH, "w") as f:
        f.write(UDEV_RULE)
    print(f"Wrote {UDEV_RULE_PATH}")
    for command in UDEV_APPLY:
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"{' '.join(command)}: {result.stderr.strip()}", file=sys.stderr)
    print("Done. Restart the agent; if /dev/uhid is still not accessible, log out and back in.")
    return 0
