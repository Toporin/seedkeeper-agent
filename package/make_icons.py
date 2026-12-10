"""Makes the platform icons from package/icons/seedkeeper-agent.png (the Seedkeeper app icon, 1000x1000):
seedkeeper-agent.ico (Windows), seedkeeper-agent.icns (macOS) and seedkeeper-agent-256.png (Linux)."""

from pathlib import Path

from PIL import Image

ICONS = Path(__file__).resolve().parent / "icons"

source = Image.open(ICONS / "seedkeeper-agent.png").convert("RGBA")
source.resize((256, 256), Image.LANCZOS).save(ICONS / "seedkeeper-agent-256.png")
source.save(ICONS / "seedkeeper-agent.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])
source.resize((1024, 1024), Image.LANCZOS).save(ICONS / "seedkeeper-agent.icns")
print("icons written in", ICONS)
