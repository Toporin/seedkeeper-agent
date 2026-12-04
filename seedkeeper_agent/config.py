"""Agent configuration: settings, browser associations and remembered approvals.

Nothing secret is stored here: associations hold the extension's public
identification keys, approvals hold secret fingerprints and hostnames.
"""

import json
import logging
import os
import threading
from pathlib import Path
from typing import Dict, Optional

from .nostr_sync import DEFAULT_RELAYS
from .paths import config_dir, ensure_private_dir

logger = logging.getLogger(__name__)

APPROVAL_MODES = ("always", "first", "never")  # confirm every fill / first fill per site / never

DEFAULT_SETTINGS = {
    "idle_timeout_minutes": 15,
    "approval_mode": "first",
    "prompt_pin_on_card_insert": True,
    "lock_when_browsers_closed": True,
    "browsers_closed_grace_seconds": 10,
    "export_min_interval_seconds": 1.0,
    "export_burst_limit": 30,  # exports per burst window before blocking
    "export_burst_window_seconds": 300,
    "password_generator_length": 16,
    "shim_autostart_agent": True,
    # Also sync the derived passwords file automatically through Nostr relays (needs '.[sync]');
    # the tray menu "Sync login databases..." works either way
    "nostr_sync": False,
    "nostr_relays": list(DEFAULT_RELAYS),
    # Linux: let browsers use the passkeys of a Seedkeeper Pro (FIDO2 applet) through a virtual
    # FIDO device (passkeys.py); needs access to /dev/uhid ('seedkeeper-agent passkeys-setup')
    "passkeys": True,
}


class Config:
    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path else config_dir() / "config.json"
        self._lock = threading.Lock()
        self.settings = dict(DEFAULT_SETTINGS)
        # card_id -> association id -> {"key": idKey, "browser": label}
        self.associations: Dict[str, Dict[str, dict]] = {}
        # card_id -> "fingerprint|host" -> "allow" | "deny"
        self.approvals: Dict[str, Dict[str, str]] = {}
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError) as exc:
            logger.error("Cannot read %s: %s; using defaults", self.path, exc)
            return
        self.settings.update({k: v for k, v in data.get("settings", {}).items() if k in DEFAULT_SETTINGS})
        if self.settings["approval_mode"] not in APPROVAL_MODES:
            self.settings["approval_mode"] = DEFAULT_SETTINGS["approval_mode"]
        self.associations = data.get("associations", {})
        self.approvals = data.get("approvals", {})

    def save(self) -> None:
        with self._lock:
            ensure_private_dir(self.path.parent)
            data = {"settings": self.settings, "associations": self.associations, "approvals": self.approvals}
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, self.path)

    # associations
    def add_association(self, card_id: str, assoc_id: str, id_key: str, browser: str) -> None:
        self.associations.setdefault(card_id, {})[assoc_id] = {"key": id_key, "browser": browser}
        self.save()

    def is_associated(self, card_id: str, assoc_id: str, id_key: str) -> bool:
        entry = self.associations.get(card_id, {}).get(assoc_id)
        return bool(entry and entry.get("key") == id_key)

    # approvals
    def get_approval(self, card_id: str, fingerprint: str, host: str) -> Optional[str]:
        return self.approvals.get(card_id, {}).get(f"{fingerprint}|{host}")

    def set_approval(self, card_id: str, fingerprint: str, host: str, decision: str) -> None:
        self.approvals.setdefault(card_id, {})[f"{fingerprint}|{host}"] = decision
        self.save()
