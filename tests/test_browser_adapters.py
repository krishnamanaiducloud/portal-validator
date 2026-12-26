"""Closed product selection, pre-navigation fallback and safe discovery."""
import asyncio
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

from playwright.async_api import Error as PlaywrightError
from pydantic import ValidationError
import pytest

from app import browser_adapters as adapters, journeys
from app.browser_engines import (
    BROWSER_ENGINES, BROWSER_PRODUCTS, BrowserNotAvailable, discover_browsers, engine_for_product, launch_browser,
)


@pytest.fixture
def pw(monkeypatch):
    monkeypatch.setenv("DISPLAY", ":1")
    driver = SimpleNamespace()
    for name in BROWSER_ENGINES:
        setattr(driver, name, SimpleNamespace(
            executable_path=str(Path.cwd() / name),
            launch=AsyncMock(return_value=SimpleNamespace(version="127.0.4")),
        ))
    return driver


def test_inventory_keeps_companion_only_separate(monkeypatch, pw):
    monkeypatch.setattr(adapters.BrowserAdapter, "executables", lambda self, *a, **k: (Path("fake"), Path("fake")))
    rows = discover_browsers(pw)
    assert {row["id"] for row in rows if row["available"]} == set(BROWSER_PRODUCTS) - {"auto"}
    assert {row["rendering_engine"] for row in rows} == {"Blink", "Gecko", "WebKit"}
    for row in rows:
        if row["id"] in {"safari", "firefox-system"}:
            assert row["installed"] and row["reason"] == "COMPANION_ONLY"
            assert not row["available"] and not row["headed"] and not row["headless"]
        else:
            assert row["engine"] == engine_for_product(row["id"])
    assert all(not getattr(pw, engine).launch.called for engine in BROWSER_ENGINES)
    assert "fake" not in json.dumps(rows)


@pytest.mark.parametrize("product", ["safari", "firefox-system", "app.exe", "/tmp/fake", ""])
def test_unknown_or_companion_only_is_never_an_executable(product):
    with pytest.raises(ValueError):
        engine_for_product(product)
    with pytest.raises(ValidationError):
        journeys.Journey(browser=product, target="https://example.test")


def test_browser_kind_is_not_a_path_and_manual_login_needs_an_operator():
    with pytest.raises(ValidationError):
        journeys.Journey(target="https://example.test", executable_path="/tmp/example")
    with pytest.raises(ValidationError, match="headed"):
        journeys.Journey(target="https://example.test", headed=False, steps=[{"action": "login", "selector": "#ok"}])


@pytest.mark.asyncio
@pytest.mark.parametrize("engine", ["firefox", "webkit"])
async def test_auto_and_fallback_never_cross_rendering_engines(monkeypatch, pw, engine):
    monkeypatch.setattr(adapters.BrowserAdapter, "executables", lambda self, *a, **k: (None, None))
    for product in (engine, "auto"):
        identity = {}
        with pytest.raises(BrowserNotAvailable):
            await launch_browser(pw, engine, browser_product=product, browser_fallback=True, identity=identity)
        assert identity["attempts"] == [{"id": engine, "outcome": "UNAVAILABLE"}]
        assert identity["actual"] is None
    with pytest.raises(ValueError, match="incompatible"):
        await launch_browser(pw, engine, browser_product="brave", browser_fallback=True)
    assert not pw.chromium.launch.called


@pytest.mark.asyncio
async def test_fallback_is_explicit_and_stop_on_first_launch(monkeypatch, pw):
    proxy = {"server": "socks5://127.0.0.1:12345"}
    def files(self, *args, **options):
        assert options == {"local": False}
        return (None, None) if self.product == "brave" else (Path("binary"), Path("full"))

    monkeypatch.setattr(adapters.BrowserAdapter, "executables", files)
    identity = {}
    with pytest.raises(BrowserNotAvailable):
        await launch_browser(pw, "chromium", browser_product="brave", identity=identity)
    assert not pw.chromium.launch.called and not identity["actual"]
    await launch_browser(pw, "chromium", browser_product="brave", browser_fallback=True, identity=identity, proxy=proxy)
    assert identity["fallback"] and identity["actual"] == "chromium"
    assert [a["outcome"] for a in identity["attempts"]] == ["UNAVAILABLE", "LAUNCHED"]
    assert pw.chromium.launch.await_count == 1
    assert pw.chromium.launch.call_args.kwargs["proxy"] == proxy
    assert pw.chromium.launch.call_args.kwargs["headless"] is True


@pytest.mark.asyncio
async def test_driver_error_sanitized_and_auto_uses_compatible_browser(monkeypatch, pw):
    monkeypatch.setattr(adapters.BrowserAdapter, "executables",
                        lambda self, *a, **k: (Path(self.product), Path(self.product)))
    pw.chromium.launch.side_effect = [PlaywrightError("sensitive failure"), SimpleNamespace(version="127.0.3")]
    identity = {}
    await launch_browser(pw, "chromium", browser_product="auto", identity=identity, headless=False, local=True)
    assert identity["actual"] == "chrome" and identity["rendering_engine"] == "Blink"
    assert identity["version"] == "127.0.3" and not identity["headless"]
    assert [a["outcome"] for a in identity["attempts"]] == ["LAUNCH_ERROR", "LAUNCHED"]
    assert "sensitive" not in json.dumps(identity)
    assert pw.chromium.launch.call_args.kwargs["executable_path"] == "chrome"


@pytest.mark.asyncio
async def test_cancellation_preserves_deadline_and_never_falls_back(monkeypatch, pw):
    monkeypatch.setattr(adapters.BrowserAdapter, "executables", lambda self, *a, **k: (Path("a"), Path("b")))
    pw.chromium.launch.side_effect = asyncio.CancelledError
    with pytest.raises(asyncio.CancelledError):
        await launch_browser(pw, "chromium", browser_product="auto")
    assert pw.chromium.launch.await_count == 1


def test_no_registry_commands_or_path_search(tmp_path, monkeypatch, pw):
    for item in ("chrome", "chrome.exe", "opera", "vivaldi", "msedge", "brave"):
        binary = tmp_path / item
        binary.touch()
        binary.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert not adapters._trusted_executable(Path("chrome"), local=True)
    for adapter in adapters.ADAPTERS:
        if not adapter.managed:
            assert all(tmp_path not in p.parents for p in adapter.installations(local=False))
    assert str(tmp_path) not in json.dumps(discover_browsers(pw))


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_writable_file_and_symlink_target_rejected(tmp_path):
    executable = tmp_path / "browser"
    executable.touch()
    executable.chmod(0o777)
    link = tmp_path / "link"
    link.symlink_to(executable)
    for path in (link, executable):
        assert not adapters._trusted_executable(path, local=False)
        assert not adapters._trusted_executable(path, local=True)


def test_linux_opera_stable_uses_the_same_trust_check(monkeypatch, pw):
    monkeypatch.setattr(sys, "platform", "linux")
    opera = next(adapter for adapter in adapters.ADAPTERS if adapter.product == "opera")
    stable = Path("/usr/lib/x86_64-linux-gnu/opera-stable/opera")
    trusted = set()
    monkeypatch.setattr(adapters, "_trusted_executable", lambda path, *, local: not local and path in trusted)
    assert opera.executables(pw, local=False) == (None, None)
    trusted.add(stable)
    assert opera.executables(pw, local=False) == (stable, stable)


def test_chromium_shell_only_matches_driver_revision(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    full = Path("/cache/chromium-1254/chrome-linux64/chrome")
    shell = adapters._headless_shell(full)
    assert shell.as_posix() == "/cache/chromium_headless_shell-1254/chrome-headless-shell-linux64/chrome-headless-shell"
    assert adapters._headless_shell(Path("/random/chrome")) is None


def test_cli_modes_and_legacy_edge(monkeypatch, tmp_path, capsys):
    configs = []

    async def run(config, **unused):
        configs.append(config)
        return {"outcome": "PASS"}

    monkeypatch.setattr(journeys, "run_journey", run)
    path = tmp_path / "config.json"
    path.write_text('{"target":"https://example.test","browser":"edge"}')
    for flags in ([], ["--headless", "--browser", "brave", "--browser-fallback"]):
        monkeypatch.setattr(sys, "argv", ["journeys", str(path), *flags])
        assert journeys.main() == 0
        assert json.loads(capsys.readouterr().out)["outcome"] == "PASS"
    assert configs[0].headed and configs[0].browser == "edge" and not configs[0].browser_fallback
    assert not configs[1].headed and configs[1].browser == "brave" and configs[1].browser_fallback
