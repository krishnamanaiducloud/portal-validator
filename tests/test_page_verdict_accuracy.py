"""Each page's verdict says what a visitor would see, and the validator's own work is not blamed on the site."""

import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

import pytest
from playwright.async_api import async_playwright

from app import health, main, security
from app.main import ScanRequest, execute_scan

TEXT = "<p>" + "This page has real content for the reader. " * 4 + "</p>"
PAGES = {
    "/": (200, "<title>Home</title><main><h1>Home</h1>" + TEXT + "".join(
        f'<a href="{path}">{path}</a> ' for path in (
            "/healthy", "/missing", "/broken", "/blank", "/soft-404", "/script-error",
            "/broken-image", "/third-party-font", "/account/logout",
        )) + "</main>"),
    "/healthy": (200, "<title>Healthy</title><main><h1>Healthy</h1>" + TEXT + "</main>"),
    "/missing": (404, "<title>Not Found</title><h1>Not Found</h1>"),
    "/broken": (500, "<title>Server Error</title><h1>Server Error</h1>"),
    "/blank": (200, "<title></title><body></body>"),
    "/soft-404": (200, "<title>Page not found</title><main><h1>Page not found</h1><p>Sorry.</p></main>"),
    "/script-error": (200, "<title>Script</title><main><h1>Script</h1>" + TEXT
                      + "<script>throw new Error('fixture failure')</script></main>"),
    "/broken-image": (200, "<title>Image</title><main><h1>Image</h1>" + TEXT + '<img src="/missing.png" alt=""></main>'),
    # The validator blocks third-party resources by default; Chrome echoes that block in the console.
    "/third-party-font": (200, '<title>Font</title><link rel="stylesheet" href="https://fonts.example.net/font.css">'
                          "<main><h1>Font</h1>" + TEXT + "</main>"),
    "/account/logout": (200, "<title>Signed out</title><main>" + TEXT + "</main>"),
}
EXPECTED = {
    "/": ("PASSED", "PASS"),
    "/healthy": ("PASSED", "PASS"),
    "/missing": ("FAILED", "HTTP_ERROR"),
    "/broken": ("FAILED", "HTTP_ERROR"),
    "/blank": ("FAILED", "BLANK_PAGE"),
    "/soft-404": ("FAILED", "SOFT_404"),
    "/script-error": ("WARNING", "PAGE_SCRIPT_ERROR"),
    "/broken-image": ("WARNING", "NON_CRITICAL_RESOURCE_FAILURE"),
    "/third-party-font": ("PASSED", "PASS"),
}


@pytest.fixture
def verdict_site(monkeypatch):
    class Handler(BaseHTTPRequestHandler):
        visited = []

        def do_GET(self):
            path = urlsplit(self.path).path
            type(self).visited.append(path)
            status, body = PAGES.get(path, (404, "<title>Not Found</title><h1>Not Found</h1>"))
            data = f"<!doctype html><html>{body}</html>".encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, _format, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    monkeypatch.setattr(security, "ALLOWED_PORTS", {*security.ALLOWED_PORTS, server.server_port})
    original_resolver = main.resolve_and_validate

    async def fixture_destination(host, allow_private):
        if host == "127.0.0.1":
            return ["127.0.0.1"]
        return await original_resolver(host, allow_private)

    monkeypatch.setattr(main, "resolve_and_validate", fixture_destination)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", Handler
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


async def require_browser():
    async with async_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("matching Playwright Chromium is not installed on this host")


@pytest.mark.asyncio
async def test_every_page_of_a_site_gets_the_verdict_a_visitor_would_expect(verdict_site):
    await require_browser()
    base, handler = verdict_site
    started = time.perf_counter()
    report = await execute_scan(ScanRequest(
        target=base + "/", authentication={"mode": "none"}, max_pages=20, max_depth=3,
        timeout_ms=15000, total_timeout_ms=120000, max_navigation_actions=0, max_discovery_scrolls=0,
        render_settle_ms=100, min_observation_ms=300, network_quiet_ms=100, blank_page_grace_ms=1000,
    ))
    elapsed = time.perf_counter() - started
    verdicts = {
        urlsplit(row["requested_url"] or row["url"]).path: (row["page_outcome"], row["page_outcome_reason"])
        for row in report["route_inventory"] if row.get("requested_url", "").startswith(base)
    }
    assert verdicts == EXPECTED
    # Security header advice is still reported, once per page, without changing the verdict.
    assert all(row["missing_security_headers"] for row in report["results"])
    # A logout link is never followed.
    assert "/account/logout" not in handler.visited
    # The blank page is recognised within its grace period, not after the 15 s route budget.
    blank = next(row for row in report["results"] if row["requested_url"].endswith("/blank"))
    assert blank["render_health"]["settle_reason"] == "EMPTY_DOCUMENT_SETTLED"
    assert elapsed < 60
    # The validator's own block of a third-party font is not a console error of that page.
    font = next(row for row in report["results"] if row["requested_url"].endswith("/third-party-font"))
    assert not any("ERR_BLOCKED_BY_CLIENT" in message for message in font["console_errors"])
    assert any(item.get("blocked_by_validator") for item in font["failed_resources"])


@pytest.mark.asyncio
@pytest.mark.parametrize("body,grace_ms,reason,has_content", [
    ("", 300, "EMPTY_DOCUMENT_SETTLED", False),
    # Content that renders within the grace period is still found.
    ("<script>setTimeout(()=>{document.body.innerHTML='<h1>Late content for the reader here</h1>'},400)</script>",
     1500, "DOM_AND_NETWORK_QUIET", True),
    # A grace of 0 keeps the previous behaviour: wait for the whole budget.
    ("", 0, "BOUNDED_TIMEOUT", False),
])
async def test_an_empty_loaded_document_stops_waiting_after_its_grace_period(body, grace_ms, reason, has_content):
    await require_browser()
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            await page.route("**/*", lambda route: route.fulfill(
                content_type="text/html", body=f"<!doctype html><html><body>{body}</body></html>",
            ))
            await page.goto("https://site.example/")
            started = time.perf_counter()
            result = await health.wait_for_render_settle(
                page, settle_ms=100, maximum_ms=3000, minimum_observation_ms=100,
                network_quiet_ms=100, blank_page_grace_ms=grace_ms,
            )
            elapsed = time.perf_counter() - started
        finally:
            await browser.close()
    assert result["settle_reason"] == reason
    assert health.meaningful_rendered_content(result) is has_content
    if reason == "EMPTY_DOCUMENT_SETTLED":
        assert elapsed < 2


def test_operators_can_allow_internal_portal_ports():
    assert security.configured_allowed_ports(None) == security.DEFAULT_ALLOWED_PORTS
    assert security.configured_allowed_ports(" 3000, 8000 ,") == {*security.DEFAULT_ALLOWED_PORTS, 3000, 8000}
    for invalid in ("http", "0", "70000", "-1"):
        with pytest.raises(ValueError):
            security.configured_allowed_ports(invalid)
