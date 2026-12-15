"""Registration with the browsers, login autostart, and how a program started by a browser is recognised."""

import json
import sys
from pathlib import Path

import pytest

from seedkeeper_agent import install, paths
from seedkeeper_agent.constants import EXTENSION_IDS, NATIVE_HOST_NAME
from seedkeeper_agent.shim import is_native_messaging_launch

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux paths")


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Browser profiles, autostart and config directories under tmp_path."""
    cfg = tmp_path / "config"
    monkeypatch.setattr(install, "CHROMIUM_DIRS", {"Google Chrome": cfg / "google-chrome",
                                                   "Chromium": cfg / "chromium"})
    monkeypatch.setattr(install, "FIREFOX_DIR", tmp_path / ".mozilla")
    monkeypatch.setattr(install, "FIREFOX_HOSTS", tmp_path / ".mozilla" / "native-messaging-hosts")
    monkeypatch.setattr(install, "SYSTEM_MANIFESTS", [tmp_path / "etc" / "chrome" / f"{NATIVE_HOST_NAME}.json"])
    monkeypatch.setattr(install, "SYSTEM_AUTOSTART", tmp_path / "etc" / "xdg" / "seedkeeper-agent.desktop")
    monkeypatch.setattr(install, "USER_AUTOSTART", cfg / "autostart" / "seedkeeper-agent.desktop")
    monkeypatch.setattr(install, "config_dir", lambda: cfg / "seedkeeper-agent")
    return tmp_path


def manifest(path: Path) -> dict:
    return json.loads(path.read_text())


@linux_only
def test_register_detected_browsers_with_given_ids(home):
    (home / "config" / "google-chrome").mkdir(parents=True)
    (home / ".mozilla").mkdir()
    done = install.register({"chromium": ["abcdefghijklmnop"]})
    assert set(done) == {"Google Chrome", "Firefox"}  # Chromium has no profile directory
    chrome = manifest(Path(done["Google Chrome"]))
    assert chrome["name"] == NATIVE_HOST_NAME and chrome["type"] == "stdio"
    # the built-in IDs, then the given ones
    assert chrome["allowed_origins"] == [f"chrome-extension://{i}/" for i in EXTENSION_IDS["chromium"] + ["abcdefghijklmnop"]]
    assert manifest(Path(done["Firefox"]))["allowed_extensions"] == EXTENSION_IDS["firefox"]
    launcher = Path(chrome["path"])
    assert launcher.exists() and "seedkeeper_agent.shim" in launcher.read_text()
    assert set(install.registered()) == {"Google Chrome", "Firefox"}

    assert install.register({"chromium": ["abcdefghijklmnop"]}) == done  # idempotent
    assert set(install.register({"chromium": ["abcdefghijklmnop"]}, all_browsers=True)) == \
        {"Google Chrome", "Chromium", "Firefox"}


@linux_only
def test_no_chromium_registration_without_an_id(home, monkeypatch):
    monkeypatch.setitem(install.EXTENSION_IDS, "chromium", [])
    (home / "config" / "google-chrome").mkdir(parents=True)
    (home / ".mozilla").mkdir()
    assert set(install.register()) == {"Firefox"}


@linux_only
def test_frozen_build_registers_its_shim(home, monkeypatch):
    shim = home / "opt" / "seedkeeper-shim"
    monkeypatch.setattr(install, "frozen_shim", lambda: shim)
    (home / ".mozilla").mkdir()
    done = install.register()
    assert manifest(Path(done["Firefox"]))["path"] == str(shim)


@linux_only
def test_package_manifests_replace_user_ones(home):
    (home / ".mozilla").mkdir()
    user = Path(install.register()["Firefox"])
    system = install.SYSTEM_MANIFESTS[0]
    system.parent.mkdir(parents=True)
    system.write_text("{}")
    assert install.register() == {"System": str(system)}
    assert not user.exists()


@linux_only
def test_uninstall_removes_everything(home):
    (home / "config" / "google-chrome").mkdir(parents=True)
    (home / ".mozilla").mkdir()
    done = install.register({"chromium": ["abcdefghijklmnop"]})
    install.set_autostart(True)
    removed = install.uninstall()
    assert set(done.values()) <= set(removed)
    assert str(install.USER_AUTOSTART) in removed
    assert install.registered() == {} and not install.autostart_enabled()
    assert not install._launcher_path().exists()
    assert install.uninstall() == []


@linux_only
def test_autostart_user_entry(home):
    assert not install.autostart_enabled()
    install.set_autostart(True)
    entry = install.USER_AUTOSTART.read_text()
    assert "seedkeeper_agent" in entry and "Hidden" not in entry
    assert install.autostart_enabled()
    install.set_autostart(False)
    assert not install.USER_AUTOSTART.exists() and not install.autostart_enabled()


@linux_only
def test_autostart_over_a_package_entry(home):
    install.SYSTEM_AUTOSTART.parent.mkdir(parents=True)
    install.SYSTEM_AUTOSTART.write_text("[Desktop Entry]\nExec=seedkeeper-agent run\n")
    assert install.autostart_enabled()
    install.set_autostart(False)  # the package's entry stays; a user entry hides it
    assert "Hidden=true" in install.USER_AUTOSTART.read_text()
    assert not install.autostart_enabled()
    install.set_autostart(True)
    assert not install.USER_AUTOSTART.exists() and install.autostart_enabled()


def test_desktop_exec_quotes_paths_with_spaces():
    assert install._desktop_exec(["/opt/My Apps/agent.AppImage", "run"]) == '"/opt/My Apps/agent.AppImage" run'


def test_extension_ids_merge_without_duplicates():
    ids = install.extension_ids({"chromium": ["a", "a"], "firefox": EXTENSION_IDS["firefox"]})
    assert ids["chromium"] == EXTENSION_IDS["chromium"] + ["a"]
    assert ids["firefox"] == EXTENSION_IDS["firefox"]


def test_native_messaging_launch():
    assert is_native_messaging_launch(["chrome-extension://abcdefghijklmnop/"])
    assert is_native_messaging_launch(["chrome-extension://abcdefghijklmnop/", "--parent-window=0"])
    assert is_native_messaging_launch(["/usr/lib/mozilla/native-messaging-hosts/x.json",
                                       "seedkeeper-browser@satochip.io"])
    assert is_native_messaging_launch([r"C:\Users\u\x.json", "{b3d1-uuid}"])
    assert not is_native_messaging_launch([])
    assert not is_native_messaging_launch(["run"])
    assert not is_native_messaging_launch(["run", "--mock-card", "cards.json"])


def test_commands_of_a_frozen_build(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "seedkeeper-agent"))
    monkeypatch.delenv("APPIMAGE", raising=False)
    ext = ".exe" if sys.platform == "win32" else ""
    assert paths.agent_command() == [str(tmp_path / f"seedkeeper-agent{ext}"), "run"]
    assert paths.frozen_shim() == tmp_path / f"seedkeeper-shim{ext}"
    if sys.platform.startswith("linux"):
        assert paths.agent_kind() == ("PyInstaller build", str(tmp_path))
        monkeypatch.setattr(paths, "LINUX_PACKAGE_DIR", tmp_path)
        assert paths.agent_kind() == (".deb/.rpm package", str(tmp_path))
    monkeypatch.setenv("APPIMAGE", "/home/u/Seedkeeper-Agent.AppImage")
    assert paths.agent_command() == ["/home/u/Seedkeeper-Agent.AppImage", "run"]
    assert paths.frozen_shim() == Path("/home/u/Seedkeeper-Agent.AppImage")
    assert paths.agent_kind() == ("AppImage", "/home/u/Seedkeeper-Agent.AppImage")


def test_commands_from_a_source_checkout(monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setenv("APPIMAGE", "/ignored.AppImage")  # only a frozen build is an AppImage
    assert paths.agent_command() == [sys.executable, "-m", "seedkeeper_agent", "run"]
    assert paths.frozen_shim() is None and paths.app_bundle() is None
    kind, location = paths.agent_kind()
    assert kind == "source checkout"
    assert location == f"{Path(paths.__file__).resolve().parent.parent} (Python {sys.executable})"


def test_print_manifest(capsys):
    from seedkeeper_agent.__main__ import main
    assert main(["print-manifest", "firefox", "--path", "/opt/seedkeeper-agent/seedkeeper-shim"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["path"] == "/opt/seedkeeper-agent/seedkeeper-shim"
    assert data["allowed_extensions"] == EXTENSION_IDS["firefox"]


def test_self_test(capsys, tmp_path, monkeypatch):
    for module in ("PySide6.QtWidgets", "coincurve", "websockets", "smartcard"):  # every part present (.[gui,sync])
        pytest.importorskip(module)
    from seedkeeper_agent import __main__ as cli
    report = tmp_path / "self-test.txt"
    assert cli.main(["self-test", "--report", str(report)]) == 0
    out = capsys.readouterr().out
    assert out == report.read_text() and out.count("ok      ") == len(cli._self_test_checks())

    def broken():
        raise ImportError("No module named 'coincurve._libsecp256k1'")
    checks = cli._self_test_checks()
    monkeypatch.setattr(cli, "_self_test_checks", lambda: [checks[0][:1] + (broken,)] + checks[1:])
    assert cli.main(["self-test"]) == 1
    assert "FAILED  Nostr sync (coincurve, websockets): ImportError: No module named 'coincurve._libsecp256k1'" \
        in capsys.readouterr().out
