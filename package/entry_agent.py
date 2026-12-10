"""PyInstaller entry point of the agent (seedkeeper-agent; also the AppImage's single program)."""
import sys

from seedkeeper_agent.__main__ import main

sys.exit(main())
