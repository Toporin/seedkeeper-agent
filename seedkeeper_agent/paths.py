"""Per-user locations of the config file and the agent socket."""

import getpass
import os
import sys
import tempfile
from pathlib import Path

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
