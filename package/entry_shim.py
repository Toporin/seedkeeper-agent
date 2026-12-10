"""PyInstaller entry point of the native messaging host the browsers start (seedkeeper-shim)."""
import sys

from seedkeeper_agent.shim import main

sys.exit(main())
