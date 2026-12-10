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

# Shown as hints in the Settings window (qt_ui.SettingsDialog)
SETTING_HINTS = {
    "idle_timeout_minutes": "Lock the card after this many minutes without any request from a browser. "
                            "0: never lock for inactivity.",
    "approval_mode": "When to ask before filling a password:\n"
                     "always: confirm every fill;\n"
                     "first: confirm the first fill of each entry on each site (\"Remember for this site\");\n"
                     "never: fill without asking.",
    "prompt_pin_on_card_insert": "Open the PIN window as soon as the card is inserted.",
    "lock_when_browsers_closed": "Lock the card when no browser has been connected for the delay below.",
    "browsers_closed_grace_seconds": "Delay, in seconds, before locking once all browsers are closed "
                                     "(with \"Lock when browsers are closed\").",
    "export_min_interval_seconds": "Minimum delay, in seconds, between two passwords read from the card.",
    "export_burst_limit": "Refuse, and alert, above this many passwords read from the card within the "
                          "window below: protects against a page or extension draining the card.",
    "export_burst_window_seconds": "Length, in seconds, of the window counted by the limit above.",
    "password_generator_length": "Length of new random passwords: proposed in the password generator, or used "
                                 "when one is made without asking.",
    "shim_autostart_agent": "Start the agent when a browser needs it and it is not running.",
    "nostr_sync": "Also sync the database of derived password accounts through Nostr relays automatically, at "
                  "unlock and after each change (needs the 'sync' extra). The tray menu \"Sync login "
                  "databases...\" works either way.",
    "nostr_relays": "Nostr relays used to sync the database of derived password accounts, one per line "
                    "(wss://...).",
    "passkeys": "Linux: let browsers use the passkeys of a Seedkeeper Pro card through a virtual FIDO device "
                "(needs 'seedkeeper-agent passkeys-setup' once). Takes effect when the agent restarts.",
}


def validate_settings(settings: dict) -> Dict[str, object]:
    """Checked copy of `settings` (every key of DEFAULT_SETTINGS). Raises ValueError."""
    result = {}
    for key, default in DEFAULT_SETTINGS.items():
        if key not in settings:
            raise ValueError(f"{key}: missing")
        value = settings[key]
        if isinstance(default, bool):
            ok = isinstance(value, bool)
        elif isinstance(default, int):
            ok = isinstance(value, int) and not isinstance(value, bool) and value >= 0
        elif isinstance(default, float):
            ok = isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0
            value = float(value)
        elif isinstance(default, list):
            ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
            value = list(value)
        else:
            ok = isinstance(value, str)
        if not ok:
            raise ValueError(f"{key}: invalid value {value!r}")
        result[key] = value
    if result["approval_mode"] not in APPROVAL_MODES:
        raise ValueError(f"approval_mode: one of {', '.join(APPROVAL_MODES)}")
    for relay in result["nostr_relays"]:
        if not relay.startswith(("wss://", "ws://")):
            raise ValueError(f"nostr_relays: {relay!r} is not a wss:// address")
    return result


class Config:
    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path else config_dir() / "config.json"
        self._lock = threading.Lock()
        self.settings = dict(DEFAULT_SETTINGS)
        # card_id -> association id -> {"key": idKey, "browser": label}
        self.associations: Dict[str, Dict[str, dict]] = {}
        # card_id -> "fingerprint|host" -> "allow" | "deny"
        self.approvals: Dict[str, Dict[str, str]] = {}
        # Extension IDs given to 'install --chrome-id/--firefox-id', added to constants.EXTENSION_IDS
        self.extension_ids: Dict[str, list] = {"chromium": [], "firefox": []}
        # Set after the first start of a packaged agent (welcome window, login autostart turned on once)
        self.first_run_done = False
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
        ids = data.get("extension_ids", {})
        self.extension_ids = {k: [i for i in ids.get(k, []) if isinstance(i, str)] for k in ("chromium", "firefox")}
        self.first_run_done = bool(data.get("first_run_done", False))

    def save(self) -> None:
        with self._lock:
            ensure_private_dir(self.path.parent)
            data = {"settings": self.settings, "associations": self.associations, "approvals": self.approvals,
                    "extension_ids": self.extension_ids, "first_run_done": self.first_run_done}
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, self.path)

    def apply(self, settings: dict, clear_associations: bool = False, clear_approvals: bool = False) -> None:
        """Settings window: replace the settings (validated first, raises ValueError), and remove
        all browser associations or remembered approvals if asked; then save."""
        checked = validate_settings(settings)
        with self._lock:
            self.settings.update(checked)
            if clear_associations:
                self.associations = {}
            if clear_approvals:
                self.approvals = {}
        self.save()

    def association_count(self) -> int:
        return sum(len(a) for a in self.associations.values())

    def approval_count(self) -> int:
        return sum(len(a) for a in self.approvals.values())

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
