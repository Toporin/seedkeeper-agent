"""Parameters of derived passwords, per master password, and their encrypted file.

In memory: {domain: {login: DerivedEntry}} per master password fingerprint, so the
entries of a site are found by domain, then by login.

Serialized (compact, for files and for sharing over small channels such as Nostr or QR
codes): zlib of the JSON
    {"v": 1, "d": {"example.com": [["alice"], ["bob", 2, 0, 12], ["carol", 1, 15, 16, 1]]}}
where each entry is [login, counter, type, length, deleted] and trailing values equal to
their default (counter 0, type 15, length 16 or 12 words for BIP39, deleted 0) are left
out. A deleted entry is kept, with deleted = 1, so that merging with an older copy does
not bring it back. Every change raises the counter, and merge() keeps the record with the
higher counter.

At rest: "ZENC\\x01" | fingerprint (4 bytes) | nonce (12 bytes) | AES-256-GCM ciphertext
and tag. The 9-byte header (magic, version and fingerprint) is the associated data, so
it is authenticated but not encrypted. The key is the first 32 bytes of the card's
derivation of the master password with the salt "data-store-v1".
"""

import json
import logging
import os
import tempfile
import zlib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Dict, Iterator, List, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .derivation import DEFAULT_TYPE, MAX_COUNTER, default_length, validate_params

logger = logging.getLogger(__name__)

FORMAT_VERSION = 1
MAGIC = b"ZENC\x01"  # format identifier and version, authenticated as part of the AAD
FINGERPRINT_LEN = 4
NONCE_LEN = 12
HEADER_LEN = len(MAGIC) + FINGERPRINT_LEN
KEY_LEN = 32
MAX_PLAINTEXT = 4 * 1024 * 1024  # bound on decompression


class StoreError(ValueError):
    """Unreadable, tampered, or newer-format store."""


@dataclass(frozen=True)
class DerivedEntry:
    domain: str
    login: str
    counter: int = 0
    ptype: int = DEFAULT_TYPE
    length: int = 16
    deleted: bool = False

    def validate(self) -> None:
        validate_params(self.domain, self.login, self.counter, self.ptype, self.length)
        if not isinstance(self.deleted, bool):
            raise ValueError("deleted must be a boolean")

    def to_list(self) -> list:
        """[login, counter, type, length, deleted] without the trailing defaults."""
        values = [self.login, self.counter, self.ptype, self.length, int(self.deleted)]
        defaults = [None, 0, DEFAULT_TYPE, default_length(self.ptype), 0]
        while len(values) > 1 and values[-1] == defaults[len(values) - 1]:
            values.pop()
        return values

    def record(self) -> bytes:
        """The serialized entry (compact JSON, UTF-8), compared to choose between two
        different records with the same counter."""
        return json.dumps(self.to_list(), separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @classmethod
    def from_list(cls, domain: str, item) -> "DerivedEntry":
        if not isinstance(item, list) or not 1 <= len(item) <= 5:
            raise StoreError("malformed entry")
        login = item[0]
        counter = item[1] if len(item) > 1 else 0
        ptype = item[2] if len(item) > 2 else DEFAULT_TYPE
        length = item[3] if len(item) > 3 else default_length(ptype)
        deleted = item[4] if len(item) > 4 else 0
        if deleted not in (0, 1) or isinstance(deleted, bool):
            raise StoreError(f"invalid entry for {domain}: deleted must be 0 or 1")
        entry = cls(domain, login, counter, ptype, length, deleted == 1)
        try:
            entry.validate()
        except ValueError as exc:
            raise StoreError(f"invalid entry for {domain}: {exc}") from exc
        return entry


@dataclass(frozen=True)
class Conflict:
    """The same login with the same counter but different parameters in both copies:
    changed on two devices before they synced. `kept` is the larger serialized record."""
    local: DerivedEntry
    remote: DerivedEntry

    @property
    def kept(self) -> DerivedEntry:
        return max(self.local, self.remote, key=DerivedEntry.record)


@dataclass
class MergeResult:
    taken: int = 0  # records added or replaced from the other copy
    conflicts: List[Conflict] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.taken > 0


class DerivedStore:
    def __init__(self, fingerprint: str):
        self.fingerprint = fingerprint  # 8 hex characters
        self.domains: Dict[str, Dict[str, DerivedEntry]] = {}

    def __len__(self) -> int:
        """Number of entries, deleted ones excluded."""
        return sum(1 for _ in self.entries())

    def __eq__(self, other) -> bool:
        return isinstance(other, DerivedStore) and self.fingerprint == other.fingerprint \
            and self.domains == other.domains

    def records(self) -> Iterator[DerivedEntry]:
        """Every record, deleted entries included."""
        for logins in self.domains.values():
            yield from logins.values()

    def entries(self) -> Iterator[DerivedEntry]:
        return (e for e in self.records() if not e.deleted)

    def for_domain(self, domain: str) -> List[DerivedEntry]:
        return [e for e in self.domains.get(domain, {}).values() if not e.deleted]

    def record(self, domain: str, login: str) -> Optional[DerivedEntry]:
        """The record of a login, deleted or not."""
        return self.domains.get(domain, {}).get(login)

    def get(self, domain: str, login: str) -> Optional[DerivedEntry]:
        entry = self.record(domain, login)
        return None if entry is None or entry.deleted else entry

    def put(self, entry: DerivedEntry) -> None:
        entry.validate()
        self.domains.setdefault(entry.domain, {})[entry.login] = entry

    def remove(self, domain: str, login: str) -> bool:
        """Mark the entry deleted, with a higher counter so that the deletion wins the merge
        with other copies. Returns False if there is no such entry."""
        entry = self.get(domain, login)
        if entry is None:
            return False
        self.put(replace(entry, counter=min(entry.counter + 1, MAX_COUNTER), deleted=True))
        return True

    def merge(self, other: "DerivedStore") -> MergeResult:
        """Merge the records of `other` (e.g. the copy on the Nostr relays) into this store.
        For a login present in both, the higher counter wins (every change raises it). On
        equal counters with different records, a conflict, the larger serialized record
        wins, so every device makes the same choice."""
        result = MergeResult()
        for entry in other.records():
            mine = self.record(entry.domain, entry.login)
            if mine is not None and entry.counter == mine.counter and entry != mine:
                conflict = Conflict(mine, entry)
                result.conflicts.append(conflict)
                take = conflict.kept is entry
            else:
                take = mine is None or entry.counter > mine.counter
            if take:
                self.put(entry)
                result.taken += 1
        return result

    def copy(self) -> "DerivedStore":
        clone = DerivedStore(self.fingerprint)
        clone.domains = {d: dict(logins) for d, logins in self.domains.items()}
        return clone

    # ------------------------------------------------------------ serialization

    def serialize(self) -> bytes:
        data = {"v": FORMAT_VERSION, "d": {
            domain: [e.to_list() for _, e in sorted(logins.items())]
            for domain, logins in sorted(self.domains.items()) if logins}}
        text = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
        return zlib.compress(text.encode("utf-8"), 9)

    @classmethod
    def deserialize(cls, fingerprint: str, raw: bytes) -> "DerivedStore":
        try:
            d = zlib.decompressobj()
            text = d.decompress(raw, MAX_PLAINTEXT)
            if d.unconsumed_tail or not d.eof:
                raise StoreError("store too large or truncated")
            data = json.loads(text.decode("utf-8"))
        except (zlib.error, UnicodeDecodeError, ValueError) as exc:
            raise StoreError(f"malformed store: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("d"), dict):
            raise StoreError("malformed store")
        if data.get("v") != FORMAT_VERSION:
            raise StoreError(f"unsupported store version {data.get('v')!r}")
        store = cls(fingerprint)
        for domain, items in data["d"].items():
            if not isinstance(items, list):
                raise StoreError("malformed store")
            for item in items:
                store.put(DerivedEntry.from_list(domain, item))
        return store


# ---------------------------------------------------------------- encryption

def encrypt(fingerprint: str, key: bytes, plaintext: bytes) -> bytes:
    header = MAGIC + bytes.fromhex(fingerprint)
    if len(header) != HEADER_LEN or len(key) != KEY_LEN:
        raise ValueError("bad fingerprint or key")
    nonce = os.urandom(NONCE_LEN)  # fresh random nonce on every write
    return header + nonce + AESGCM(key).encrypt(nonce, plaintext, header)


def decrypt(fingerprint: str, key: bytes, blob: bytes) -> bytes:
    from cryptography.exceptions import InvalidTag
    if not blob.startswith(MAGIC):
        raise StoreError("unknown file format or version")
    header = blob[:HEADER_LEN]
    if header[len(MAGIC):].hex() != fingerprint:
        raise StoreError(f"store belongs to master password {header[len(MAGIC):].hex()}, not {fingerprint}")
    if len(blob) < HEADER_LEN + NONCE_LEN + 16:
        raise StoreError("store truncated")
    nonce = blob[HEADER_LEN:HEADER_LEN + NONCE_LEN]
    try:
        return AESGCM(key).decrypt(nonce, blob[HEADER_LEN + NONCE_LEN:], header)
    except InvalidTag:
        raise StoreError("store cannot be decrypted (wrong key or tampered)") from None


def seal(store: DerivedStore, key: bytes) -> bytes:
    return encrypt(store.fingerprint, key, store.serialize())


def unseal(fingerprint: str, key: bytes, blob: bytes) -> DerivedStore:
    return DerivedStore.deserialize(fingerprint, decrypt(fingerprint, key, blob))


def blob_fingerprint(blob: bytes) -> Optional[str]:
    if not blob.startswith(MAGIC) or len(blob) < HEADER_LEN:
        return None
    return blob[len(MAGIC):HEADER_LEN].hex()


# --------------------------------------------------------------------- files

def store_path(directory: Path, fingerprint: str) -> Path:
    return Path(directory) / f"derived-{fingerprint}.zenc"


def write_atomic(path: Path, blob: bytes) -> None:
    """A crash leaves either the old or the new file, never a torn one."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")  # created with mode 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        if hasattr(os, "O_DIRECTORY"):  # persist the rename (POSIX)
            dfd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def save_file(path: Path, store: DerivedStore, key: bytes) -> None:
    write_atomic(path, seal(store, key))


def load_file(path: Path, fingerprint: str, key: bytes) -> DerivedStore:
    return unseal(fingerprint, key, Path(path).read_bytes())

