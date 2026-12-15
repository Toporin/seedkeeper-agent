"""Per-user locations of the config file and the agent socket."""

import getpass
import os
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

from .constants import APP_DIR_NAME


def config_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / APP_DIR_NAME


def runtime_dir() -> Path:
    """Directory holding the socket. Created with mode 0700 by ensure_private_dir()."""
    if sys.platform == "darwin":
        return config_dir()
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        return Path(runtime) / APP_DIR_NAME
    return Path(tempfile.gettempdir()) / f"{APP_DIR_NAME}-{os.getuid()}"


def socket_address() -> str:
    """Unix socket path, or Windows named pipe name, for the current user."""
    override = os.environ.get("SEEDKEEPER_AGENT_SOCKET")
    if override:
        return override
    if sys.platform == "win32":
        return rf"\\.\pipe\{APP_DIR_NAME}-{getpass.getuser()}"
    return str(runtime_dir() / "agent.sock")


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        st = path.stat()
        if st.st_uid != os.getuid():
            raise PermissionError(f"{path} is not owned by the current user")
        os.chmod(path, 0o700)


# --- executables (source checkout, frozen build, AppImage, macOS app bundle) ---

def is_frozen() -> bool:
    """True in a PyInstaller build (Windows installer, macOS app, Linux packages and AppImage)."""
    return bool(getattr(sys, "frozen", False))


def appimage_path() -> Optional[Path]:
    """The AppImage file the agent runs from: sys.executable is then inside a temporary mount."""
    path = os.environ.get("APPIMAGE")
    return Path(path) if path and is_frozen() else None


def app_bundle() -> Optional[Path]:
    """macOS: the .app bundle of a frozen build."""
    if sys.platform != "darwin" or not is_frozen():
        return None
    for parent in Path(sys.executable).resolve().parents:
        if parent.suffix == ".app":
            return parent
    return None


LINUX_PACKAGE_DIR = Path("/opt/seedkeeper-agent")  # .deb and .rpm (package/linux/nfpm.yaml)


def agent_kind() -> Tuple[str, str]:
    """Which copy of the agent this is, and where it is (About window, log), e.g. ("AppImage", "/home/u/x.AppImage").
    Several copies may be installed, and only one runs at a time (the socket)."""
    appimage = appimage_path()
    if appimage:
        return "AppImage", str(appimage)
    bundle = app_bundle()
    if bundle:
        return "macOS app", str(bundle)
    if is_frozen():
        folder = Path(sys.executable).resolve().parent
        if sys.platform == "win32":
            return "Windows installation", str(folder)
        if folder == LINUX_PACKAGE_DIR:
            return ".deb/.rpm package", str(folder)
        return "PyInstaller build", str(folder)
    return "source checkout", f"{Path(__file__).resolve().parent.parent} (Python {sys.executable})"


def _sibling(name: str) -> Path:
    return Path(sys.executable).with_name(name + (".exe" if sys.platform == "win32" else ""))


def agent_command() -> List[str]:
    """Command that runs the agent (shim autostart, login autostart)."""
    appimage = appimage_path()
    if appimage:
        return [str(appimage), "run"]
    if is_frozen():
        return [str(_sibling("seedkeeper-agent")), "run"]
    return [sys.executable, "-m", "seedkeeper_agent", "run"]


def frozen_shim() -> Optional[Path]:
    """Executable the browsers start in a frozen build (None from a source checkout: install writes a launcher).
    The AppImage is a single program: it acts as the shim when a browser starts it (shim.is_native_messaging_launch)."""
    appimage = appimage_path()
    if appimage:
        return appimage
    return _sibling("seedkeeper-shim") if is_frozen() else None
