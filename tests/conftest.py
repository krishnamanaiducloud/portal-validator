"""Shared test setup."""

import os
import sys
from pathlib import Path

# Several fixtures point HOME at a temporary directory to isolate session state.
# On Linux and macOS, Playwright looks for its browsers under HOME, so without
# this the browser tests skip as "Chromium is not installed". Pin the real
# location once, before any test changes HOME. Windows uses LOCALAPPDATA instead.
if "PLAYWRIGHT_BROWSERS_PATH" not in os.environ and sys.platform != "win32":
    cache = Path.home() / ("Library/Caches" if sys.platform == "darwin" else ".cache") / "ms-playwright"
    if cache.is_dir():
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(cache)
