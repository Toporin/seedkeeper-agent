"""Registers the native messaging host with browsers, and the agent at login.

register() writes one manifest per browser, listing the allowed extension IDs (constants.EXTENSION_IDS plus those
given to 'install', kept in config.json) and the program the browser starts: the frozen shim executable, the AppImage,
or, from a source checkout, a small launcher next to the config (browsers cannot pass arguments to a host, and the shim
must run with this Python environment). It is idempotent: a packaged agent runs it at every start, which follows a
moved AppImage or app and covers browsers installed later.

The Linux packages (.deb, .rpm) install system-wide manifests and autostart entry instead (SYSTEM_MANIFESTS,
SYSTEM_AUTOSTART); register() then writes no per-user manifest, and removes any older one.
"""

import json
import logging
import os
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from .constants import EXTENSION_IDS, NATIVE_HOST_NAME
from .paths import agent_command, config_dir, frozen_shim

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

# Windows: written for every browser, installed or not (Vivaldi and Opera read Google Chrome's key)
WINDOWS_REGISTRY_KEYS = {
    "Google Chrome": r"Software\Google\Chrome\NativeMessagingHosts",
    "Chromium": r"Software\Chromium\NativeMessagingHosts",
    "Microsoft Edge": r"Software\Microsoft\Edge\NativeMessagingHosts",
    "Brave": r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    "Firefox": r"Software\Mozilla\NativeMessagingHosts",
}
WINDOWS_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
WINDOWS_RUN_VALUE = "SeedkeeperAgent"

# Linux packages: manifests and autostart entry installed for all users (package/linux/nfpm.yaml)
SYSTEM_MANIFESTS = [Path(p) / f"{NATIVE_HOST_NAME}.json" for p in (
    "/etc/opt/chrome/native-messaging-hosts",
    "/etc/chromium/native-messaging-hosts",
    "/etc/opt/edge/native-messaging-hosts",
    "/usr/lib/mozilla/native-messaging-hosts",
    "/usr/lib64/mozilla/native-messaging-hosts",
)]
SYSTEM_AUTOSTART = Path("/etc/xdg/autostart/seedkeeper-agent.desktop")
USER_AUTOSTART = _BASE / "autostart" / "seedkeeper-agent.desktop"
MACOS_LAUNCH_AGENT = Path.home() / "Library" / "LaunchAgents" / "com.satochip.seedkeeper-agent.plist"


def _launcher_path() -> Path:
    return config_dir() / ("seedkeeper-shim.bat" if sys.platform == "win32" else "seedkeeper-shim")


def write_launcher() -> Path:
    """The program the browsers start: the frozen shim or AppImage, else a launcher for this Python environment."""
    frozen = frozen_shim()
    if frozen is not None:
        return frozen
    path = _launcher_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        path.write_text(f'@echo off\r\n"{sys.executable}" -m seedkeeper_agent.shim %*\r\n')
    else:
        path.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m seedkeeper_agent.shim "$@"\n')
        os.chmod(path, 0o755)
    return path


def chromium_manifest(launcher: Path, extension_ids: Iterable[str]) -> dict:
    return {"name": NATIVE_HOST_NAME, "description": DESCRIPTION, "path": str(launcher), "type": "stdio",
            "allowed_origins": [f"chrome-extension://{i}/" for i in extension_ids]}


def firefox_manifest(launcher: Path, extension_ids: Iterable[str]) -> dict:
    return {"name": NATIVE_HOST_NAME, "description": DESCRIPTION, "path": str(launcher), "type": "stdio",
            "allowed_extensions": list(extension_ids)}


def extension_ids(extra: Optional[Dict[str, List[str]]] = None) -> Dict[str, List[str]]:
    """Built-in IDs plus extra ones (config.json 'extension_ids'), without duplicates."""
    extra = extra or {}
    return {kind: list(dict.fromkeys(EXTENSION_IDS[kind] + list(extra.get(kind, [])))) for kind in EXTENSION_IDS}


def system_manifests() -> List[Path]:
    """Manifests installed by a Linux package."""
    return [p for p in SYSTEM_MANIFESTS if p.exists()] if sys.platform.startswith("linux") else []


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2) + "\n"
    if not path.exists() or path.read_text() != text:
        path.write_text(text)


def _user_manifests() -> List[Path]:
    return [base / "NativeMessagingHosts" / f"{NATIVE_HOST_NAME}.json" for base in CHROMIUM_DIRS.values()] \
        + [FIREFOX_HOSTS / f"{NATIVE_HOST_NAME}.json"]


def register(extra_ids: Optional[Dict[str, List[str]]] = None, all_browsers: bool = False) -> Dict[str, str]:
    """Writes the manifests. Returns {browser: manifest location}. Without any Chromium extension ID (store IDs not
    known yet, none given to 'install'), Chromium browsers are skipped."""
    ids = extension_ids(extra_ids)
    if not ids["chromium"]:
        logger.warning("no Chromium extension ID known: Chromium browsers not registered")
    launcher = write_launcher()
    done = {}

    if sys.platform == "win32":
        import winreg
        manifests = {}
        for kind, make in (("chromium", chromium_manifest), ("firefox", firefox_manifest)):
            if ids[kind]:
                manifests[kind] = config_dir() / f"{NATIVE_HOST_NAME}.{kind}.json"
                _write_json(manifests[kind], make(launcher, ids[kind]))
        for browser, key in WINDOWS_REGISTRY_KEYS.items():
            manifest = manifests.get("firefox" if browser == "Firefox" else "chromium")
            if manifest is None:
                continue
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{key}\{NATIVE_HOST_NAME}") as handle:
                winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, str(manifest))
            done[browser] = rf"HKCU\{key}\{NATIVE_HOST_NAME}"
        return done

    system = system_manifests()
    extra = any(set(ids[k]) - set(EXTENSION_IDS[k]) for k in ids)
    if system and not extra:
        # Installed by a package: per-user manifests would duplicate (and may outlive) the system ones. Only IDs
        # given to 'install' (e.g. an unpacked extension) still need per-user manifests, below.
        for path in _user_manifests():
            if path.exists():
                path.unlink()
        return {"System": ", ".join(str(p) for p in system)}

    if ids["chromium"]:
        for browser, base in CHROMIUM_DIRS.items():
            if not all_browsers and not base.exists():
                continue
            path = base / "NativeMessagingHosts" / f"{NATIVE_HOST_NAME}.json"
            _write_json(path, chromium_manifest(launcher, ids["chromium"]))
            done[browser] = str(path)
    if ids["firefox"] and (all_browsers or FIREFOX_DIR.exists()):
        path = FIREFOX_HOSTS / f"{NATIVE_HOST_NAME}.json"
        _write_json(path, firefox_manifest(launcher, ids["firefox"]))
        done["Firefox"] = str(path)
    return done


# Kept for callers of the previous API
def install(chrome_ids: List[str], firefox_ids: List[str], all_browsers: bool = False) -> Dict[str, str]:
    return register({"chromium": chrome_ids, "firefox": firefox_ids}, all_browsers)


def registered() -> Dict[str, str]:
    """Where the host is registered now: {browser: location}."""
    if sys.platform == "win32":
        import winreg
        found = {}
        for browser, key in WINDOWS_REGISTRY_KEYS.items():
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"{key}\{NATIVE_HOST_NAME}"):
                    found[browser] = rf"HKCU\{key}\{NATIVE_HOST_NAME}"
            except OSError:
                pass
        return found
    found = {str(p): str(p) for p in system_manifests()}
    names = list(CHROMIUM_DIRS) + ["Firefox"]
    for browser, path in zip(names, _user_manifests()):
        if path.exists():
            found[browser] = str(path)
    return found


def uninstall() -> List[str]:
    """Removes the per-user registration: manifests or registry keys, launcher, login autostart.
    The packages' system-wide files are removed by the package manager."""
    removed = []
    if sys.platform == "win32":
        import winreg
        for key in WINDOWS_REGISTRY_KEYS.values():
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"{key}\{NATIVE_HOST_NAME}")
                removed.append(rf"HKCU\{key}\{NATIVE_HOST_NAME}")
            except OSError:
                pass
        paths = [config_dir() / f"{NATIVE_HOST_NAME}.{kind}.json" for kind in ("chromium", "firefox")]
    else:
        paths = _user_manifests()
    paths.append(_launcher_path())
    for path in paths:
        if path.exists():
            path.unlink()
            removed.append(str(path))
    if autostart_enabled():
        removed += set_autostart(False)
    return removed


# --- login autostart -----------------------------------------------------------

def _desktop_exec(cmd: List[str]) -> str:
    return " ".join(f'"{c}"' if any(ch in c for ch in ' "\\') else c for c in cmd)


def _desktop_entry(hidden: bool = False) -> str:
    entry = ("[Desktop Entry]\nType=Application\nName=Seedkeeper Agent\n"
             f"Exec={_desktop_exec(agent_command())}\nX-GNOME-Autostart-enabled=true\nNoDisplay=true\n")
    return entry + ("Hidden=true\n" if hidden else "")


def _hidden(path: Path) -> bool:
    text = path.read_text(errors="replace")
    return "Hidden=true" in text or "X-GNOME-Autostart-enabled=false" in text


def autostart_enabled() -> bool:
    """Whether the agent starts at login (the OS entry is the setting: nothing is kept in config.json)."""
    if sys.platform == "win32":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY) as handle:
                winreg.QueryValueEx(handle, WINDOWS_RUN_VALUE)
            return True
        except OSError:
            return False
    if sys.platform == "darwin":
        return MACOS_LAUNCH_AGENT.exists()
    if USER_AUTOSTART.exists():  # a user entry overrides the system one (XDG autostart)
        return not _hidden(USER_AUTOSTART)
    return SYSTEM_AUTOSTART.exists()


def set_autostart(enabled: bool) -> List[str]:
    """Start the agent at login (XDG autostart, LaunchAgent, or HKCU Run key). Returns the entries changed."""
    cmd = agent_command()
    if sys.platform == "win32":
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY) as handle:
            if enabled:
                winreg.SetValueEx(handle, WINDOWS_RUN_VALUE, 0, winreg.REG_SZ, " ".join(f'"{c}"' for c in cmd))
            else:
                try:
                    winreg.DeleteValue(handle, WINDOWS_RUN_VALUE)
                except OSError:
                    return []
        return [rf"HKCU\{WINDOWS_RUN_KEY}\{WINDOWS_RUN_VALUE}"]

    if sys.platform == "darwin":
        path = MACOS_LAUNCH_AGENT
        if not enabled:
            if path.exists():
                path.unlink()
                return [str(path)]
            return []
        args = "".join(f"<string>{_xml(c)}</string>" for c in cmd)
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

    # Linux: with a package's system entry, the user entry only hides it (Hidden=true)
    path = USER_AUTOSTART
    if SYSTEM_AUTOSTART.exists():
        if enabled:
            if path.exists():
                path.unlink()
                return [str(path)]
            return []
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_desktop_entry(hidden=True))
        return [str(path)]
    if not enabled:
        if path.exists():
            path.unlink()
            return [str(path)]
        return []
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_desktop_entry())
    return [str(path)]


def _xml(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
