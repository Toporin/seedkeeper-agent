# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec: one folder with two programs sharing the same libraries,
#   seedkeeper-agent  the agent (windowed on Windows and macOS), also the AppImage's single program;
#   seedkeeper-shim   the native messaging host the browsers start (console: it speaks on stdin/stdout).
# macOS: wrapped in "Seedkeeper Agent.app" (menu bar app, no Dock icon).
# Build: pyinstaller --noconfirm package/seedkeeper_agent.spec  (after python package/make_icons.py)

import platform
import re
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

ROOT = Path(SPECPATH).parent
PACKAGE = ROOT / "package"
ICONS = PACKAGE / "icons"
VERSION = re.search(r'__version__ = "([^"]+)"', (ROOT / "seedkeeper_agent" / "__init__.py").read_text()).group(1)
SYSTEM = platform.system()
ICON = {"Windows": ICONS / "seedkeeper-agent.ico", "Darwin": ICONS / "seedkeeper-agent.icns"}.get(
    SYSTEM, ICONS / "seedkeeper-agent-256.png")

datas = []
datas += collect_data_files("mnemonic")  # BIP39 wordlists (derived passwords)
datas += collect_data_files("pysatochip", includes=["cert/*"])  # CA certificates of the card authenticity check
datas += collect_data_files("publicsuffixlist")  # site matching
datas += collect_data_files("certifi")  # CA certificates of the wss:// Nostr relays
hidden = collect_submodules("seedkeeper_agent")  # optional modules imported lazily (passkeys, nostr_sync, ...)
# Nostr sync, imported inside functions. coincurve's native module coincurve._libsecp256k1 imports its own copy of
# cffi's backend, coincurve._cffi_backend, from C code, so PyInstaller cannot see it: without collect_submodules the
# bundle lacks it and 'import coincurve' fails (this broke sync in the packaged agents). websockets imports its client
# lazily. certifi gives the CA certificates of the wss:// relays (python.org's macOS Python has none).
# 'seedkeeper-agent self-test' (run by each build script) checks that they load.
binaries = collect_dynamic_libs("coincurve")
hidden += collect_submodules("coincurve") + ["_cffi_backend", "websockets.asyncio.client", "certifi"]
excludes = ["tkinter", "PySide6.QtNetwork", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtSql", "PySide6.QtTest"]


def analysis(script):
    return Analysis([str(PACKAGE / script)], pathex=[str(ROOT)], binaries=binaries, datas=datas, hiddenimports=hidden,
                    excludes=excludes, noarchive=False)


agent = analysis("entry_agent.py")
shim = analysis("entry_shim.py")


def executable(a, name, console):
    return EXE(PYZ(a.pure), a.scripts, [], exclude_binaries=True, name=name, icon=str(ICON), console=console,
               strip=False, upx=False)


coll = COLLECT(
    executable(agent, "seedkeeper-agent", console=SYSTEM == "Linux"),
    executable(shim, "seedkeeper-shim", console=True),
    agent.binaries, agent.datas, shim.binaries, shim.datas,
    strip=False, upx=False, name="seedkeeper-agent")

if SYSTEM == "Darwin":
    app = BUNDLE(
        coll,
        name="Seedkeeper Agent.app",
        icon=str(ICON),
        bundle_identifier="io.satochip.seedkeeper-agent",
        version=VERSION,
        info_plist={
            "CFBundleName": "Seedkeeper Agent",
            "CFBundleDisplayName": "Seedkeeper Agent",
            "CFBundleExecutable": "seedkeeper-agent",
            "CFBundleShortVersionString": VERSION,
            "CFBundleVersion": VERSION,
            "LSUIElement": True,  # menu bar app: no Dock icon
            "NSHighResolutionCapable": True,
            "NSHumanReadableCopyright": "GPL-3.0, Satochip",
        })
