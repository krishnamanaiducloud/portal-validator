"""Closed browser catalogue. Discovery checks files, never executes a candidate.

Playwright supplies the managed revision. Branded Blink browsers are selected
only from known installation locations. Paths, versions from registry strings,
shell commands, user profiles and driver endpoints are never request options.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import sys
from typing import Literal, get_args

from playwright.async_api import Browser, Error as PlaywrightError, Playwright


BrowserEngine = Literal["chromium", "firefox", "webkit"]
BrowserProduct = Literal["auto", "chromium", "chrome", "msedge", "brave", "opera", "vivaldi", "firefox", "webkit"]
BROWSER_ENGINES = get_args(BrowserEngine)
BROWSER_PRODUCTS = get_args(BrowserProduct)
RENDERERS = {"chromium": "Blink", "firefox": "Gecko", "webkit": "WebKit"}


class BrowserNotAvailable(OSError):
    """A compatible browser could not be started before any navigation."""


def _windows_root(folder: int) -> Path | None:
    # Ask Windows for known folders instead of trusting PATH or registry
    # command strings. Only the interactive runner can use per-user installs.
    import ctypes

    buf = ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None, folder, None, 0, buf) == 0:
        root = Path(buf.value)
        if root.is_absolute() and not root.drive.startswith("\\\\"):
            return root
    return None


def _windows_elevated() -> bool:
    import ctypes

    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _trusted_executable(path: Path, *, local: bool, managed: bool = False) -> bool:
    """Reject untrusted executables and paths through writable directories."""
    if not path.is_absolute():
        return False
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            return False
        if sys.platform == "win32":
            if resolved.drive.startswith("\\\\"):
                return False
            # Per-user driver installations are private to a non-elevated
            # owner. Under elevation use a system installation instead.
            if managed and not _windows_elevated():
                return True
            roots = [38, 42]  # Program Files and Program Files (x86)
            if local and not _windows_elevated():
                roots.append(28)  # Local AppData
            return any((root := _windows_root(key)) and path.is_relative_to(root)
                       and resolved.is_relative_to(root) for key in roots)
        # Check the lexical and resolved paths. Packaged Chromium revisions
        # may be symlinks in a read-only image. Never trust a writable ancestor.
        trusted_uids = {0}
        if managed or local:
            trusted_uids.add(os.geteuid())
        for node in {resolved, *resolved.parents, *path.parents}:
            info = node.stat()
            if info.st_uid not in trusted_uids or info.st_mode & 0o022:
                return False
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def _headless_shell(chromium: Path) -> Path | None:
    """Match only the driver revision, including an installation with --only-shell."""
    for folder in chromium.parents:
        match = re.fullmatch(r"chromium-(\d+)", folder.name)
        if match:
            base = folder.with_name("chromium_headless_shell-" + match[1])
            directory = chromium.relative_to(folder).parts[0]
            if directory.startswith("chrome-") and sys.platform != "darwin":
                directory = directory.replace("chrome-", "chrome-headless-shell-", 1)
            filename = "chrome-headless-shell.exe" if sys.platform == "win32" else "chrome-headless-shell"
            if sys.platform == "darwin":
                directory = directory.replace("chrome-mac-", "chrome-headless-shell-mac-")
            return base / directory / filename
    return None


@dataclass(frozen=True)
class BrowserAdapter:
    product: str
    label: str
    engine: BrowserEngine
    windows: tuple[str, ...] = ()
    linux: tuple[str, ...] = ()
    mac: tuple[str, ...] = ()
    companion_only: bool = False

    @property
    def managed(self):
        return self.product in BROWSER_ENGINES

    def installations(self, *, local: bool):
        if sys.platform == "win32":
            for folder in (38, 42, 28) if local else (38, 42):
                if root := _windows_root(folder):
                    for path in self.windows:
                        yield root / path
        elif sys.platform == "darwin":
            for path in self.mac:
                yield Path("/Applications") / path
                if local:
                    yield Path.home() / "Applications" / path
        elif sys.platform.startswith("linux"):
            yield from map(Path, self.linux)

    def executables(self, playwright, *, local: bool) -> tuple[Path | None, Path | None]:
        """Return headless and full executable candidates without running them."""
        if self.managed:
            full = Path(getattr(playwright, self.engine).executable_path)
            shell = _headless_shell(full) if self.engine == "chromium" else None
            if not _trusted_executable(full, local=local, managed=True):
                full = None
            if shell and _trusted_executable(shell, local=local, managed=True):
                return shell, full
            return full, full
        binary = next((p for p in self.installations(local=local) if _trusted_executable(p, local=local)), None)
        return binary, binary

    def status(self, playwright, *, local: bool) -> dict:
        headless, full = self.executables(playwright, local=local)
        installed = bool(headless or full)
        runnable = installed and not self.companion_only
        display = not sys.platform.startswith("linux") or bool(os.environ.get("DISPLAY"))
        return {
            "id": self.product, "label": self.label, "engine": self.engine,
            "rendering_engine": RENDERERS[self.engine],
            "mode": "companion_only" if self.companion_only else "playwright",
            "installed": installed, "available": runnable,
            "headed": bool(runnable and full and display), "headless": bool(runnable and headless),
            "reason": "NOT_DETECTED" if not installed else "COMPANION_ONLY" if self.companion_only else None,
        }

    async def launch(self, playwright, *, headless: bool, proxy, local: bool):
        if self.companion_only:
            raise BrowserNotAvailable("Companion-only browser")
        shell, full = self.executables(playwright, local=local)
        binary = shell if headless else full
        if not binary or (not headless and sys.platform.startswith("linux") and not os.environ.get("DISPLAY")):
            raise BrowserNotAvailable("Browser or graphical display unavailable")
        options = {"headless": headless}
        if proxy:
            options["proxy"] = proxy
        if self.engine == "chromium":
            options["args"] = ["--disable-dev-shm-usage"]
        elif self.engine == "firefox":
            # Firefox can request an implicit /favicon.ico from its browser
            # UI, outside page routing and the per-journey request counter.
            options["firefox_user_prefs"] = {"browser.chrome.site_icons": False}
        # Always pass the validated binary for branded browsers. Use the
        # managed full browser if this Playwright install lacks its shell.
        if not self.managed or self.engine == "chromium" and headless and shell == full:
            options["executable_path"] = str(binary)
        return await getattr(playwright, self.engine).launch(**options)


ADAPTERS = (
    BrowserAdapter("chromium", "Playwright Chromium", "chromium"),
    BrowserAdapter("chrome", "Google Chrome", "chromium",
                   ("Google/Chrome/Application/chrome.exe",), ("/opt/google/chrome/chrome",),
                   ("Google Chrome.app/Contents/MacOS/Google Chrome",)),
    BrowserAdapter("msedge", "Microsoft Edge", "chromium",
                   ("Microsoft/Edge/Application/msedge.exe",), ("/opt/microsoft/msedge/msedge",),
                   ("Microsoft Edge.app/Contents/MacOS/Microsoft Edge",)),
    BrowserAdapter("brave", "Brave", "chromium",
                   ("BraveSoftware/Brave-Browser/Application/brave.exe",), ("/opt/brave.com/brave/brave",),
                   ("Brave Browser.app/Contents/MacOS/Brave Browser",)),
    BrowserAdapter("opera", "Opera", "chromium",
                   ("Opera/opera.exe", "Programs/Opera/opera.exe"),
                   ("/usr/lib/x86_64-linux-gnu/opera/opera", "/usr/lib64/opera/opera",
                    "/usr/lib/x86_64-linux-gnu/opera-stable/opera"),
                   ("Opera.app/Contents/MacOS/Opera",)),
    BrowserAdapter("vivaldi", "Vivaldi", "chromium",
                   ("Vivaldi/Application/vivaldi.exe",), ("/opt/vivaldi/vivaldi-bin",),
                   ("Vivaldi.app/Contents/MacOS/Vivaldi",)),
    BrowserAdapter("firefox", "Playwright Firefox", "firefox"),
    BrowserAdapter("webkit", "Playwright WebKit", "webkit"),
    BrowserAdapter("firefox-system", "Firefox (system)", "firefox",
                   ("Mozilla Firefox/firefox.exe",), ("/usr/lib/firefox/firefox", "/usr/lib64/firefox/firefox"),
                   ("Firefox.app/Contents/MacOS/firefox",), companion_only=True),
    BrowserAdapter("safari", "Safari", "webkit", mac=("Safari.app/Contents/MacOS/Safari",), companion_only=True),
)


def engine_for_product(product: BrowserProduct) -> BrowserEngine | None:
    if product == "auto":
        return None
    if product not in BROWSER_PRODUCTS:
        raise ValueError("Unsupported browser product")
    return next(a.engine for a in ADAPTERS if a.product == product)


def discover_browsers(playwright: Playwright, *, local: bool = False) -> list[dict]:
    return [adapter.status(playwright, local=local) for adapter in ADAPTERS]


async def launch_browser(
    playwright: Playwright, engine: BrowserEngine, *, proxy=None, browser_product: BrowserProduct | None = None,
    browser_fallback: bool = False, headless: bool = True, identity: dict | None = None, local: bool = False,
) -> Browser:
    """Only substitute a compatible executable before opening any page."""
    if engine not in BROWSER_ENGINES:
        raise ValueError("Unsupported browser engine")
    product = engine if browser_product is None else browser_product
    if engine_for_product(product) not in (None, engine):
        raise ValueError("Browser product and engine are incompatible")
    eligible = [a for a in ADAPTERS if a.engine == engine and not a.companion_only]
    if product != "auto":
        eligible.sort(key=lambda a: a.product != product)
        if not browser_fallback:
            eligible = eligible[:1]
    attempts = []
    if identity is not None:
        identity.update(requested=product, actual=None, engine=engine, rendering_engine=RENDERERS[engine],
                        version=None, headless=headless, fallback=False, attempts=attempts)
    for adapter in eligible:
        attempt = {"id": adapter.product, "outcome": "STARTING"}
        attempts.append(attempt)
        try:
            browser = await adapter.launch(playwright, headless=headless, proxy=proxy, local=local)
        except BrowserNotAvailable:
            attempt["outcome"] = "UNAVAILABLE"
        except (PlaywrightError, OSError):
            attempt["outcome"] = "LAUNCH_ERROR"
        else:
            attempt["outcome"] = "LAUNCHED"
            if identity is not None:
                version = browser.version
                identity.update(actual=adapter.product, fallback=product not in ("auto", adapter.product),
                                version=version if re.fullmatch(r"[\d.]{1,64}", version) else None)
            return browser
    raise BrowserNotAvailable("No compatible browser could be started")
