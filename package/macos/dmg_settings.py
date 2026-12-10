# dmgbuild settings: python -m dmgbuild -s package/macos/dmg_settings.py -D app=<app> "Seedkeeper Agent" <dmg>
import os.path

application = defines.get("app", "dist/Seedkeeper Agent.app")  # noqa: F821 (defined by dmgbuild)
appname = os.path.basename(application)

format = "UDZO"
files = [application]
symlinks = {"Applications": "/Applications"}
icon_locations = {appname: (140, 120), "Applications": (500, 120)}
window_rect = ((100, 100), (640, 280))
default_view = "icon-view"
icon_size = 96
