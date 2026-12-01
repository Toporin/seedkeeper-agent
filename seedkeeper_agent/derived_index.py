"""Derived passwords known while the card is unlocked: the master passwords on the card,
and the open store (derived_store.py) of each one in use.

A master password is identified by its 4-byte fingerprint (8 hex characters, from its
secret header), so a backup card holding the same master password uses the same store
file. New derived passwords use the dedicated master password, labelled
DEDICATED_LABEL, created on the card the first time it is needed.
"""

import hashlib
import logging
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import derived_store, matching
from .constants import EXPORT_ALLOWED, EXPORT_MASK, SECRET_TYPE_MASTER_PASSWORD
from .derived_store import DerivedEntry, DerivedStore

logger = logging.getLogger(__name__)

DEDICATED_LABEL = "Seedkeeper-agent-master-password"
MASTER_PASSWORD_SIZE = 64
ENTRY_ID_RE = re.compile(r"^d-[0-9a-f]{8}-[0-9a-f]{16}$")


def entry_id(fingerprint: str, domain: str, login: str) -> str:
    """Stable, opaque id given to the extension as the entry's uuid."""
    digest = hashlib.sha256(f"{domain}\n{login}".encode("utf-8")).hexdigest()[:16]
    return f"d-{fingerprint}-{digest}"


def is_entry_id(value) -> bool:
    return isinstance(value, str) and bool(ENTRY_ID_RE.match(value))


@dataclass
class MasterPassword:
    sid: int
    fingerprint: str
    label: str
    export_rights: int

    @property
    def derivable(self) -> bool:
        # The applet derives only from master passwords whose export rights allow plain export
        return self.export_rights & EXPORT_MASK == EXPORT_ALLOWED


def _candidate_domains(page: matching.ParsedUrl) -> List[str]:
    """Keys under which an entry matching this page can be stored: the host and its parent
    domains, each with and without the page's port. match_entry() then decides."""
    hosts = [page.host]
    if not matching._is_ip(page.host):
        labels = page.host.split(".")
        hosts = [".".join(labels[i:]) for i in range(len(labels))]
    port = page.effective_port()
    out = []
    for host in hosts:
        out.append(host)
        if port is not None:
            out.append(f"{host}:{port}")
    return out


class DerivedIndex:
    def __init__(self, directory: Path):
        self.directory = Path(directory)
        self.lock = threading.RLock()
        self.masters: Dict[str, MasterPassword] = {}
        self.stores: Dict[str, DerivedStore] = {}
        self.store_keys: Dict[str, bytes] = {}
        self.sync_keys: Dict[str, bytes] = {}
        self.unreadable: Dict[str, str] = {}  # fingerprint -> reason; never overwritten

    def clear(self) -> None:
        with self.lock:
            self.masters.clear()
            self.stores.clear()
            self.store_keys.clear()
            self.sync_keys.clear()
            self.unreadable.clear()

    # ------------------------------------------------------------- masters

    def set_masters(self, headers) -> None:
        with self.lock:
            self.masters = {}
            for h in headers:
                if h.type != SECRET_TYPE_MASTER_PASSWORD or not h.fingerprint:
                    continue
                try:
                    label = bytes(h.label).decode("utf-8")
                except UnicodeDecodeError:
                    label = ""
                if h.fingerprint in self.masters:  # same master password twice: keep the first
                    continue
                self.masters[h.fingerprint] = MasterPassword(h.sid, h.fingerprint, label, h.export_rights)

    def add_master(self, master: MasterPassword) -> None:
        with self.lock:
            self.masters[master.fingerprint] = master

    def dedicated(self) -> Optional[MasterPassword]:
        """The master password labelled DEDICATED_LABEL with the lowest sid, derivable or not."""
        candidates = [m for m in self.masters.values() if m.label == DEDICATED_LABEL]
        return min(candidates, key=lambda m: m.sid) if candidates else None

    def has_file(self, fingerprint: str) -> bool:
        return derived_store.store_path(self.directory, fingerprint).exists()

    def fingerprints_in_use(self) -> List[str]:
        """Master passwords on the card that have a store file, plus the dedicated one."""
        with self.lock:
            out = [fp for fp in self.masters if self.has_file(fp)]
            dedicated = self.dedicated()
            if dedicated and dedicated.fingerprint not in out:
                out.append(dedicated.fingerprint)
            return out

    # -------------------------------------------------------------- stores

    def open(self, fingerprint: str, key: bytes) -> DerivedStore:
        """Load the store file, or start an empty store. Raises StoreError if the file cannot
        be read; that store is then never written over."""
        with self.lock:
            path = derived_store.store_path(self.directory, fingerprint)
            try:
                store = derived_store.load_file(path, fingerprint, key) if path.exists() \
                    else DerivedStore(fingerprint)
            except (OSError, derived_store.StoreError) as exc:
                self.unreadable[fingerprint] = str(exc)
                raise derived_store.StoreError(str(exc)) from exc
            self.stores[fingerprint] = store
            self.store_keys[fingerprint] = key
            return store

    def save(self, fingerprint: str) -> None:
        with self.lock:
            if fingerprint in self.unreadable:
                raise derived_store.StoreError(self.unreadable[fingerprint])
            derived_store.save_file(derived_store.store_path(self.directory, fingerprint),
                                    self.stores[fingerprint], self.store_keys[fingerprint])

    def put(self, fingerprint: str, entry: DerivedEntry) -> None:
        with self.lock:
            self.stores[fingerprint].put(entry)
            self.save(fingerprint)

    def remove(self, fingerprint: str, domain: str, login: str) -> None:
        with self.lock:
            if self.stores[fingerprint].remove(domain, login):
                self.save(fingerprint)

    def count(self) -> int:
        with self.lock:
            return sum(len(s) for s in self.stores.values())

    # ------------------------------------------------------------- lookups

    def find(self, url: str, submit_url: Optional[str]) -> List[Tuple[str, str, DerivedEntry, matching.MatchResult]]:
        """(id, fingerprint, entry, match) for each entry matching the page, found by domain."""
        page = matching.parse_url(url)
        if page is None or page.scheme is None:
            return []
        out = []
        with self.lock:
            candidates = _candidate_domains(page)
            for fp, store in self.stores.items():
                if fp not in self.masters:
                    continue
                for domain in candidates:
                    for entry in store.for_domain(domain):
                        match = matching.match_entry(url, submit_url, [entry.domain])
                        if match is not None:
                            out.append((entry_id(fp, entry.domain, entry.login), fp, entry, match))
        return out

    def lookup(self, eid: str) -> Optional[Tuple[str, DerivedEntry]]:
        if not is_entry_id(eid):
            return None
        fp = eid[2:10]
        with self.lock:
            store = self.stores.get(fp)
            if store is None:
                return None
            for entry in store.entries():
                if entry_id(fp, entry.domain, entry.login) == eid:
                    return fp, entry
        return None
