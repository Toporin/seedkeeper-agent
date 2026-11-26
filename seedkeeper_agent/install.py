"""Registers the native messaging host with browsers, and the agent at login.

Writes a small launcher next to the config (browsers cannot pass arguments to
a host, and the shim must run with this Python environment), then one manifest
per browser that lists only the given extension IDs.
"""

import json
import logging
import os
import sys
from pathlib import Path
from typing import Dict, List

from .constants import NATIVE_HOST_NAME
from .paths import config_dir

logger = logging.getLogger(__name__)

DESCRIPTION = "Seedkeeper Agent native messaging host"

if sys.platform == "darwin":
    _BASE = Path.home() / "Library" / "Application Support"
    CHROMIUM_DIRS = {
        "Google Chrome": _BASE / "Google" / "Chrome",
        "Chromium": _BASE / "Chromium",
        "Brave": _BASE / "BraveSoftware" / "Brave-Browser",
        "Microsoft Edge": _BASE / "Microsoft Edge",
        "Vivaldi": _BASE / "Vivaldi",
    }
    FIREFOX_DIR = _BASE / "Mozilla"
    FIREFOX_HOSTS = FIREFOX_DIR / "NativeMessagingHosts"
else:
    _BASE = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    CHROMIUM_DIRS = {
        "Google Chrome": _BASE / "google-chrome",
        "Chromium": _BASE / "chromium",
        "Brave": _BASE / "BraveSoftware" / "Brave-Browser",
        "Microsoft Edge": _BASE / "microsoft-edge",
        "Vivaldi": _BASE / "vivaldi",
    }
    FIREFOX_DIR = Path.home() / ".mozilla"
    FIREFOX_HOSTS = FIREFOX_DIR / "native-messaging-hosts"

WINDOWS_REGISTRY_KEYS = {
    "Google Chrome": r"Software\Google\Chrome\NativeMessagingHosts",
    "Chromium": r"Software\Chromium\NativeMessagingHosts",
    "Microsoft Edge": r"Software\Microsoft\Edge\NativeMessagingHosts",
    "Firefox": r"Software\Mozilla\NativeMessagingHosts",
}


def write_launcher() -> Path:
    directory = config_dir()
    directory.mkdir(parents=True, exist_ok=True)
    if getattr(sys, "frozen", False):
        return Path(sys.executable).with_name("seedkeeper-shim" + (".exe" if sys.platform == "win32" else ""))
    if sys.platform == "win32":
        path = directory / "seedkeeper-shim.bat"
        path.write_text(f'@echo off\r\n"{sys.executable}" -m seedkeeper_agent.shim %*\r\n')
    else:
        path = directory / "seedkeeper-shim"
        path.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m seedkeeper_agent.shim "$@"\n')
        os.chmod(path, 0o755)
    return path


def chromium_manifest(launcher: Path, extension_ids: List[str]) -> dict:
    return {"name": NATIVE_HOST_NAME, "description": DESCRIPTION, "path": str(launcher), "type": "stdio",
            "allowed_origins": [f"chrome-extension://{i}/" for i in extension_ids]}


def firefox_manifest(launcher: Path, extension_ids: List[str]) -> dict:
    return {"name": NATIVE_HOST_NAME, "description": DESCRIPTION, "path": str(launcher), "type": "stdio",
            "allowed_extensions": list(extension_ids)}


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def install(chrome_ids: List[str], firefox_ids: List[str], all_browsers: bool = False) -> Dict[str, str]:
    """Returns {browser: manifest location}."""
    launcher = write_launcher()
    done = {}
    if sys.platform == "win32":
        import winreg
        manifests = {}
        if chrome_ids:
            manifests["chromium"] = config_dir() / f"{NATIVE_HOST_NAME}.chromium.json"
            _write_json(manifests["chromium"], chromium_manifest(launcher, chrome_ids))
        if firefox_ids:
            manifests["firefox"] = config_dir() / f"{NATIVE_HOST_NAME}.firefox.json"
            _write_json(manifests["firefox"], firefox_manifest(launcher, firefox_ids))
        for browser, key in WINDOWS_REGISTRY_KEYS.items():
            manifest = manifests.get("firefox" if browser == "Firefox" else "chromium")
            if manifest is None:
                continue
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{key}\{NATIVE_HOST_NAME}") as handle:
                winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, str(manifest))
            done[browser] = rf"HKCU\{key}\{NATIVE_HOST_NAME}"
        return done

    if chrome_ids:
        for browser, base in CHROMIUM_DIRS.items():
            if not all_browsers and not base.exists():
                continue
            path = base / "NativeMessagingHosts" / f"{NATIVE_HOST_NAME}.json"
            _write_json(path, chromium_manifest(launcher, chrome_ids))
            done[browser] = str(path)
    if firefox_ids and (all_browsers or FIREFOX_DIR.exists()):
        path = FIREFOX_HOSTS / f"{NATIVE_HOST_NAME}.json"
        _write_json(path, firefox_manifest(launcher, firefox_ids))
        done["Firefox"] = str(path)
    return done


def uninstall() -> List[str]:
    removed = []
    if sys.platform == "win32":
        import winreg
        for key in WINDOWS_REGISTRY_KEYS.values():
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"{key}\{NATIVE_HOST_NAME}")
                removed.append(key)
            except OSError:
                pass
        return removed
    paths = [base / "NativeMessagingHosts" / f"{NATIVE_HOST_NAME}.json" for base in CHROMIUM_DIRS.values()]
    paths.append(FIREFOX_HOSTS / f"{NATIVE_HOST_NAME}.json")
    for path in paths:
        if path.exists():
            path.unlink()
            removed.append(str(path))
    removed += set_autostart(False)
    return removed


def _agent_command() -> List[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "run"]
    return [sys.executable, "-m", "seedkeeper_agent", "run"]


def set_autostart(enabled: bool) -> List[str]:
    """Start the agent at login (XDG autostart, LaunchAgent, or HKCU Run key)."""
    cmd = _agent_command()
    if sys.platform == "win32":
        import winreg
        key = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as handle:
            if enabled:
                winreg.SetValueEx(handle, "SeedkeeperAgent", 0, winreg.REG_SZ,
                                  " ".join(f'"{c}"' for c in cmd))
            else:
                try:
                    winreg.DeleteValue(handle, "SeedkeeperAgent")
                except OSError:
                    return []
        return [rf"HKCU\{key}\SeedkeeperAgent"]
    if sys.platform == "darwin":
        path = Path.home() / "Library" / "LaunchAgents" / "com.satochip.seedkeeper-agent.plist"
        if not enabled:
            if path.exists():
                path.unlink()
                return [str(path)]
            return []
        args = "".join(f"<string>{c}</string>" for c in cmd)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>'
            '<key>Label</key><string>com.satochip.seedkeeper-agent</string>'
            f'<key>ProgramArguments</key><array>{args}</array>'
            '<key>RunAtLoad</key><true/></dict></plist>\n')
        return [str(path)]
    path = _BASE / "autostart" / "seedkeeper-agent.desktop"
    if not enabled:
        if path.exists():
            path.unlink()
            return [str(path)]
        return []
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("[Desktop Entry]\nType=Application\nName=Seedkeeper Agent\n"
                    f"Exec={' '.join(cmd)}\nX-GNOME-Autostart-enabled=true\nNoDisplay=true\n")
    return [str(path)]
