"""Large public sites (Coursera, edX style) are validated without blaming the site for the validator's own limits.

Each case reproduces behaviour observed on live sites:
- a tab whose aria-controls names an element that never exists, re-rendered by its framework on click;
- a tab list that exists only while another tab is selected;
- a menu button covered by a cookie banner;
- page assets served from the site's own CDN subdomain or from a third-party CDN.
"""

import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

import pytest
from playwright.async_api import async_playwright

from app import main, security
from app.discovery import (
    UI_VIEW_ACTIVATION,
    ActivationOutcomeError,
    discover_page_routes,
    expand_safe_navigation,
    perform_route_navigation,
)
from app.main import ScanRequest, execute_scan

TEXT = "<p>" + "Course catalogue content for the reader. " * 4 + "</p>"

# React-style tabs: every click re-renders the tab buttons (new elements), and
# aria-controls names "results", an id that never exists in the document.
REACT_TABS = """<!doctype html><html><body><main><h1>Careers</h1>
<div role="tablist" aria-label="Roles" id="tabs"></div><section><ul id="list"></ul></section></main>
<script>
const roles = {Analyst: ['SQL basics', 'Dashboards'], Developer: ['Python', 'APIs'], Designer: ['UX', 'Figma']};
let selected = 'Analyst';
function render() {
  tabs.innerHTML = Object.keys(roles).map(name =>
    `<button role="tab" aria-controls="results" aria-selected="${name === selected}">${name}</button>`).join('');
  for (const button of tabs.querySelectorAll('button')) button.onclick = () => { selected = button.textContent; render(); };
  list.innerHTML = roles[selected].map(item => `<li>${item}</li>`).join('');
}
render();
</script></body></html>"""

# A tab that becomes selected but changes nothing else, with a dangling panel: still a failure.
INERT_TAB = """<!doctype html><html><body><main><h1>Careers</h1><p>Static content for the reader.</p>
<div role="tablist" aria-label="Roles">
<button role="tab" aria-controls="results" aria-selected="true">Analyst</button>
<button role="tab" aria-controls="results" aria-selected="false"
  onclick="for (const b of this.parentNode.children) b.setAttribute('aria-selected', String(b === this))">Developer</button>
</div></main></body></html>"""

# The category tab list exists only while "Courses" is selected (edX home page pattern).
DEPENDENT_TABS = """<!doctype html><html><body><main><h1>Learn</h1>
<div role="tablist" aria-label="Product">
  <button role="tab" aria-selected="true">Courses</button><button role="tab" aria-selected="false">Degrees</button>
</div><div id="filters"></div><p id="content">Courses for every learner.</p></main>
<script>
const product = document.querySelectorAll('[aria-label=Product] [role=tab]');
function showFilters(show) {
  filters.innerHTML = show ? `<div role="tablist" aria-label="Filter courses">
    <button role="tab" aria-selected="true">Data</button><button role="tab" aria-selected="false">Health</button></div>` : '';
  for (const tab of filters.querySelectorAll('[role=tab]')) tab.onclick = () => {
    for (const other of filters.querySelectorAll('[role=tab]')) other.setAttribute('aria-selected', String(other === tab));
    content.textContent = tab.textContent + ' courses for every learner.';
  };
}
for (const tab of product) tab.onclick = () => {
  for (const other of product) other.setAttribute('aria-selected', String(other === tab));
  content.textContent = tab.textContent + ' for every learner.';
  showFilters(tab.textContent === 'Courses');
};
showFilters(true);
</script></body></html>"""

COVERED_MENU = """<!doctype html><html><body>
<header><nav aria-label="Main">
  <button aria-expanded="false" aria-controls="m1"
    onclick="m1.hidden=!m1.hidden;this.setAttribute('aria-expanded',String(!m1.hidden))">Explore</button>
  <ul id="m1" hidden><li><a href="/catalog">Catalog</a></li></ul><a href="/about">About</a>
</nav></header><main><h1>Home</h1>""" + TEXT + """</main>
<div style="position:fixed;inset:0;background:rgba(0,0,0,.4);z-index:999">
  <div role="dialog" aria-label="Cookies"><p>We use cookies.</p><button>Accept</button></div></div>
</body></html>"""


async def require_browser():
    async with async_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("matching Playwright Chromium is not installed on this host")


async def open_page(playwright, documents):
    browser = await playwright.chromium.launch(headless=True)
    page = await browser.new_page()
    await page.route("**/*", lambda route: route.fulfill(
        content_type="text/html", body=documents.get(urlsplit(route.request.url).path, "<!doctype html><p>none</p>"),
    ))
    return browser, page


def views(routes, *labels):
    found = {route.label: route for route in routes if route.view_control}
    return [found[label] for label in labels]


@pytest.mark.asyncio
async def test_a_re_rendered_tab_with_a_dangling_panel_reference_is_activated():
    await require_browser()
    async with async_playwright() as playwright:
        browser, page = await open_page(playwright, {"/": REACT_TABS})
        try:
            await page.goto("https://site.example/")
            developer, designer = views(await discover_page_routes(page, 0), "Developer", "Designer")
            assert developer.view_control["kind"] == "panel"  # aria-controls="results", never present
            for route in (developer, designer):
                started = time.perf_counter()
                _, transitioned, method = await perform_route_navigation(
                    page, route.url, UI_VIEW_ACTIVATION, 10000, view_control=route.view_control,
                    activation_timeout_ms=3000,
                )
                assert (transitioned, method) == (True, "UI_TAB_CONTROL")
                assert time.perf_counter() - started < 2
            assert await page.locator("#list").inner_text() == "UX\nFigma"
        finally:
            await browser.close()


@pytest.mark.asyncio
async def test_a_tab_that_changes_nothing_still_fails_even_with_a_dangling_panel_reference():
    await require_browser()
    async with async_playwright() as playwright:
        browser, page = await open_page(playwright, {"/": INERT_TAB})
        try:
            await page.goto("https://site.example/")
            (developer,) = views(await discover_page_routes(page, 0), "Developer")
            with pytest.raises(ActivationOutcomeError) as failure:
                await perform_route_navigation(
                    page, developer.url, UI_VIEW_ACTIVATION, 10000, view_control=developer.view_control,
                    activation_timeout_ms=1000,
                )
            assert failure.value.classification == "ACTIVATION_TIMEOUT"
        finally:
            await browser.close()


@pytest.mark.asyncio
async def test_a_tab_removed_by_an_earlier_activation_is_restored_by_reloading_its_page():
    await require_browser()
    async with async_playwright() as playwright:
        browser, page = await open_page(playwright, {"/": DEPENDENT_TABS})
        try:
            await page.goto("https://site.example/")
            degrees, health = views(await discover_page_routes(page, 0), "Degrees", "Health")
            await perform_route_navigation(
                page, degrees.url, UI_VIEW_ACTIVATION, 10000, view_control=degrees.view_control,
                activation_timeout_ms=2000,
            )
            assert await page.locator("#filters [role=tab]").count() == 0  # "Health" no longer exists
            started = time.perf_counter()
            response, transitioned, _ = await perform_route_navigation(
                page, health.url, UI_VIEW_ACTIVATION, 10000, view_control=health.view_control,
                activation_timeout_ms=2000,
            )
            assert transitioned and response is not None  # the page was reloaded once
            assert await page.locator("#content").inner_text() == "Health courses for every learner."
            assert time.perf_counter() - started < 6  # 2 s search, reload, activate; not the 10 s budget
        finally:
            await browser.close()


@pytest.mark.asyncio
async def test_a_menu_button_under_a_cookie_banner_is_skipped_quickly_and_links_are_kept():
    await require_browser()
    async with async_playwright() as playwright:
        browser, page = await open_page(playwright, {"/": COVERED_MENU})
        try:
            await page.goto("https://site.example/")
            started = time.perf_counter()
            totals = await expand_safe_navigation(page, 50, timeout_ms=15000, explored_controls=set())
            assert time.perf_counter() - started < 5
            assert totals["activated"] == 0 and totals["skipped"] == 1 and totals["unresolved"] == 1
            assert {"https://site.example/about"} <= {route.url for route in totals["routes"]}
            # The validator never clicks the consent banner.
            assert await page.locator("[aria-label=Cookies]").is_visible()
        finally:
            await browser.close()


@pytest.mark.parametrize("host,root,expected", [
    ("images.cdn.edx.org", "www.edx.org", True),
    ("edx.org", "www.edx.org", True),
    ("static.example.com", "portal.example.com", True),
    ("cdn.example.co.uk", "www.example.co.uk", True),
    ("other.co.uk", "www.example.co.uk", False),
    ("d3njjcbhbojbot.cloudfront.net", "www.coursera.org", False),
    ("img-c.udemycdn.com", "www.udemy.com", False),
    ("evil-edx.org", "www.edx.org", False),
    ("10.0.0.5", "10.0.0.4", False),
    ("10.0.0.4", "10.0.0.4", True),
])
def test_same_site_hosts_are_limited_to_the_scanned_sites_own_domain(host, root, expected):
    assert security.same_site_host(host, root) is expected


@pytest.fixture
def cdn_site(monkeypatch):
    """A page on 127.0.0.1 whose image is served by a second server addressed as "localhost"."""
    class Handler(BaseHTTPRequestHandler):
        cdn_requests = 0

        def do_GET(self):
            if self.headers.get("Host", "").startswith("localhost"):
                type(self).cdn_requests += 1
                data, content_type = (
                    b"<svg xmlns='http://www.w3.org/2000/svg' width='4' height='4'/>", "image/svg+xml",
                )
            else:
                data = (f"<!doctype html><title>Catalog</title><main><h1>Catalog</h1>{TEXT}"
                        f"<img src='http://localhost:{self.server.server_port}/logo.svg' alt='logo'></main>").encode()
                content_type = "text/html"
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, _format, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    monkeypatch.setattr(security, "ALLOWED_PORTS", {*security.ALLOWED_PORTS, server.server_port})
    original_resolver = main.resolve_and_validate

    async def fixture_destination(host, allow_private):
        if host in {"127.0.0.1", "localhost"}:
            return ["127.0.0.1"]
        return await original_resolver(host, allow_private)

    monkeypatch.setattr(main, "resolve_and_validate", fixture_destination)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/", Handler
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.asyncio
@pytest.mark.parametrize("allow_third_party,loaded", [(False, False), (True, True)])
async def test_third_party_assets_load_only_when_the_operator_allows_them(cdn_site, allow_third_party, loaded):
    await require_browser()
    target, handler = cdn_site
    handler.cdn_requests = 0
    report = await execute_scan(ScanRequest(
        target=target, authentication={"mode": "none"}, max_pages=1, max_depth=0,
        timeout_ms=10000, total_timeout_ms=45000, max_navigation_actions=0, max_discovery_scrolls=0,
        render_settle_ms=100, min_observation_ms=300, network_quiet_ms=100, check_security_headers=False,
        allow_third_party_resources=allow_third_party,
    ))
    (page,) = report["results"]
    blocked = [item for item in page["failed_resources"] if item.get("blocked_by_validator")]
    assert (handler.cdn_requests > 0) is loaded
    assert bool(blocked) is not loaded
    assert page["page_outcome"] == ("PASSED" if loaded else "WARNING")
    assert report["scan_configuration"]["allow_third_party_resources"] is allow_third_party
