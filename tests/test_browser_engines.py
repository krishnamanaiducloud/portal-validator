"""Run the real scan path against a local dynamic site in each supported engine."""

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from playwright.async_api import async_playwright

from app import main
from app.browser_engines import BROWSER_ENGINES
from app.main import ScanRequest, app, execute_scan
from test_public_access_scan import public_access_site, scan_request


def test_browser_selection_is_closed_and_has_a_backward_compatible_default():
    assert ScanRequest(target="example.test").browser_engine == "chromium"
    with TestClient(app) as client:
        settings = client.get("/api/scan-settings").json()
        assert settings["browser_engines"] == ["chromium", "firefox", "webkit"]
        response = client.post("/api/scans", json={"target": "example.test", "browser_engine": "custom-executable"})
        assert response.status_code == 422
        assert "custom-executable" not in response.text


@pytest.fixture
def redirect_site(public_access_site, monkeypatch):
    origin, handler = public_access_site
    # Both names reach the same listener, but only the target was authorized.
    # Server receipts catch a browser accidentally following a second 3xx.
    blocked = origin.replace("127.0.0.1", "localhost") + "/forbidden"
    redirects = {
        "/start": (301, "/step"),
        "/step": (302, "/dashboard"),
        "/data": (302, "/ready"),
        "/bad-script": (302, "/bad-script-next"),
        "/bad-script-next": (301, blocked),
        "/bad-page": (301, "/bad-page-next"),
        "/bad-page-next": (302, blocked),
    }

    def get(self):
        path = urlsplit(self.path).path
        handler.receipts[("GET", path)] += 1
        if path != "/cookie" and self.headers.get("Cookie"):
            handler.receipts[("COOKIE", path)] += 1
        if path in redirects:
            status, location = redirects[path]
            self.send_response(status)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"""<!doctype html><title>Workspace</title>
        <main><h1>Interactive workspace</h1><p id="content">Loading site data</p></main>
        <script>
        fetch('/data').then(r => r.text()).then(text => {
            if (text === "Data loaded") document.getElementById('content').dataset.ready = 'yes';
        });
        </script>
        <script src="/bad-script"></script>"""
        if path == "/ready":
            body = b"Data loaded"
        if path == "/plain":
            body = b"""<!doctype html><title>Directory</title>
            <main><h1>Public directory of important information</h1>
            <input name="query"><a href="/plain">Home page link</a></main>"""
        if (path == "/protected" and self.headers.get("Authorization") != "Bearer fixture-authorized"
                or path == "/cookie" and self.headers.get("Cookie") != "session=fixture-authorized"):
            self.send_response(403)
            self.send_header("cf-mitigated", "challenge")
            body = b"<html>Verification required</html>"
        else:
            self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    monkeypatch.setattr(handler, "do_GET", get)
    return origin, handler


async def scan(engine, origin, path, **kwargs):
    async with async_playwright() as playwright:
        if not Path(getattr(playwright, engine).executable_path).is_file():
            pytest.skip(f"Playwright {engine} is not installed")
    return await execute_scan(scan_request(
        origin + path, browser_engine=engine, max_pages=1, max_depth=0,
        check_performance=False, check_links=False, readiness_timeout_ms=2000,
        **kwargs,
    ))


@pytest.mark.asyncio
@pytest.mark.parametrize("engine", BROWSER_ENGINES)
async def test_real_document_and_subresource_redirects_use_the_same_policy(engine, redirect_site):
    origin, handler = redirect_site
    report = await scan(engine, origin, "/start", readiness_selector="[data-ready=yes]")
    assert report["results"], report.get("authentication_error")
    row, = report["results"]
    assert row["status"] == 200 and row["final_url"] == origin + "/dashboard"
    assert [hop["status"] for hop in row["redirects"]] == [301, 302]
    assert row["page_load_status"] == "LOADED"
    assert handler.receipts[("GET", "/ready")] == 1
    assert handler.receipts[("GET", "/bad-script-next")] == 1
    assert handler.receipts[("GET", "/forbidden")] == 0
    assert any(failure.get("blocked_by_validator") for failure in row["failed_resources"])


@pytest.mark.asyncio
@pytest.mark.parametrize("engine", BROWSER_ENGINES)
@pytest.mark.parametrize("path,limit", [("/bad-page", 5), ("/start", 1)])
async def test_invalid_second_hop_or_redirect_limit_never_reaches_target(engine, redirect_site, path, limit):
    origin, handler = redirect_site
    report = await scan(engine, origin, path, max_redirects=limit)
    assert report["summary"]["healthy_routes"] == 0
    assert handler.receipts[("GET", "/bad-page-next" if path == "/bad-page" else "/step")] == 1
    assert handler.receipts[("GET", "/forbidden")] == handler.receipts[("GET", "/dashboard")] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("engine", BROWSER_ENGINES)
async def test_browser_applies_scoped_authorization_and_validates_rendered_content(engine, redirect_site):
    origin, _ = redirect_site
    report = await scan(
        engine, origin, "/protected", readiness_selector="[data-ready=yes]",
        authentication={"mode": "bearer", "token": "fixture-authorized"},
    )
    assert report["results"], report.get("authentication_error")
    row, = report["results"]
    assert row["status"] == 200 and row["page_load_status"] == "LOADED"
    assert "fixture-authorized" not in json.dumps(report)


@pytest.mark.asyncio
@pytest.mark.parametrize("engine", BROWSER_ENGINES)
async def test_pinned_relay_and_cookie_scope_with_no_system_dns(engine, redirect_site, monkeypatch):
    origin, handler = redirect_site
    hostname = "browser-fixture.invalid"
    origin = origin.replace("127.0.0.1", hostname)
    resolve = main.resolve_and_validate

    async def fixture_dns(host, allow_private):
        if host == hostname:
            return ["127.0.0.1"]
        return await resolve(host, allow_private)

    monkeypatch.setattr(main, "resolve_and_validate", fixture_dns)
    report = await scan(
        engine, origin, "/cookie", readiness_selector="[data-ready=yes]",
        authentication={"mode": "cookies", "cookies": [{
            "name": "session", "value": "fixture-authorized", "secure": False, "path": "/cookie",
        }]},
    )
    assert report["results"], report.get("authentication_error")
    row, = report["results"]
    assert row["status"] == 200 and row["page_load_status"] == "LOADED"
    assert handler.receipts[("GET", "/ready")] == 1
    assert not any(method == "COOKIE" for method, _ in handler.receipts)
    assert "fixture-authorized" not in json.dumps(report)


@pytest.mark.asyncio
async def test_firefox_does_not_report_validator_dom_lookup_warnings(redirect_site):
    origin, _ = redirect_site
    async with async_playwright() as playwright:
        if not Path(playwright.firefox.executable_path).is_file():
            pytest.skip("Playwright Firefox is not installed")
    report = await execute_scan(scan_request(
        origin + "/plain", browser_engine="firefox", check_performance=False,
    ))
    row, = report["results"]
    assert row["console_errors"] == []
    assert row["page_outcome"] == "PASSED"
