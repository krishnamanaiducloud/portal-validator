"""An unpacked MV3 extension, a temporary browser profile and a local access gate."""

import json
import mimetypes
import os
import secrets
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest
from playwright.sync_api import expect, sync_playwright

EXTENSION = Path(__file__).resolve().parents[1] / "companion"


def test_companion_has_no_persistent_access():
    manifest = json.loads((EXTENSION / "manifest.json").read_text())
    assert manifest["manifest_version"] == 3
    assert set(manifest["permissions"]) == {"activeTab", "scripting", "storage"}
    scripts = "\n".join(path.read_text(encoding="utf-8") for path in EXTENSION.glob("*.js"))
    assert "storage?.session" in scripts
    assert not any(channel in scripts for channel in ("storage.local", "storage.sync", "fetch(", "sendBeacon("))
    assert not {"host_permissions", "content_scripts", "background", "externally_connectable"} & manifest.keys()
    assert "default-src 'none'" in manifest["content_security_policy"]["extension_pages"]


@pytest.fixture(scope="module")
def companion(tmp_path_factory):
    with sync_playwright() as pw:
        channel = os.environ.get("PV_COMPANION_CHANNEL", "chromium")
        assert channel in {"chromium", "chrome", "msedge", "brave"}
        binary = os.environ.get("PV_COMPANION_CHROMIUM_EXECUTABLE")
        if channel == "chromium" and not binary and not Path(pw.chromium.executable_path).is_file():
            pytest.skip("Companion tests require full Playwright Chromium")
        # Branded builds use the developer protocol on Playwright's private
        # pipe. Never run these tests on an existing profile or a remote port.
        options = (
            {"args": [f"--disable-extensions-except={EXTENSION}", f"--load-extension={EXTENSION}"]}
            if channel == "chromium" else
            {"args": ["--enable-unsafe-extension-debugging"], "ignore_default_args": ["--disable-extensions"]}
        )
        if channel == "brave":
            options["executable_path"] = os.environ["PV_BRAVE_EXECUTABLE"]
        elif channel == "chromium" and binary:
            options["executable_path"] = binary
        else:
            options["channel"] = channel
        context = pw.chromium.launch_persistent_context(
            tmp_path_factory.mktemp("companion-profile"), headless=True, **options,
        )
        try:
            tab = context.pages[0]
            tab.goto("about:blank")
            cdp = context.browser.new_browser_cdp_session()
            if channel != "chromium":
                cdp.send("Extensions.loadUnpacked", {"path": str(EXTENSION)})
            [extension] = [item for item in cdp.send("Extensions.getExtensions")["extensions"]
                           if item["name"] == "Portal Validator"]
            assert extension["enabled"]
            [target] = cdp.send("Target.getTargets", {"filter": [{"type": "tab"}]})["targetInfos"]
            # Playwright does not expose the toolbar popup as a Page. Control its
            # real HTML in a background tab while the ordinary tab stays active.
            popup = context.new_page()
            popup.goto(f"chrome-extension://{extension['id']}/popup.html")
            tab.bring_to_front()

            granted_origin = None

            def check(selector="", *, activate=True):
                nonlocal granted_origin
                origin = tab.evaluate("location.origin")
                if activate and granted_origin != origin:
                    # Chromium retains activeTab across same-origin navigations.
                    # Reopening a still-active toolbar popup can crash headless Chromium.
                    cdp.send("Extensions.triggerAction", {"id": extension["id"], "targetId": target["targetId"]})
                    granted_origin = origin
                popup.evaluate("""selector => {
                    document.querySelector('#marker').value = selector;
                    document.querySelector('button').click();
                }""", selector)
                popup.locator("#check button:enabled").wait_for(timeout=5000)
                raw = popup.locator("#report").text_content()
                return json.loads(raw) if raw else None

            yield tab, popup, check
        finally:
            context.close()


def test_companion_observes_guarded_session_without_replaying_requests(companion):
    tab, popup, check = companion
    nonce = secrets.token_hex(16)
    requests = []

    class Gate(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.command)
            authorized = self.headers.get("Cookie") == f"fixture={nonce}"
            self.send_response(200 if authorized else 403)
            self.send_header("Content-Type", "text/html")
            if not authorized:
                self.send_header("cf-mitigated", "challenge")
            self.end_headers()
            self.wfile.write(b'<link rel="icon" href="data:,">')
            if authorized:
                self.wfile.write(f"""<title>{nonce}</title><main></main>
                    <script>document.querySelector('main').innerHTML =
                      '<h1 data-private="{nonce}">Protected dashboard {nonce}</h1>';</script>""".encode())
            else:
                self.wfile.write(b"<title>Just a moment...</title><form id=challenge-form>Check required</form>")

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Gate) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            url = f"{origin}/private/{nonce}?token={nonce}"
            tab.goto(url)
            assert check(activate=False) is None
            assert popup.locator("#evidence").is_hidden()
            blocked = check("main")
            assert blocked["document_http_status"] == 403
            assert blocked["outcome"] == "CHALLENGE_REQUIRED"
            tab.context.add_cookies([{"url": origin, "name": "fixture", "value": nonce, "httpOnly": True}])
            tab.reload(wait_until="networkidle")
            before = len(requests)
            observed = check(f'[data-private="{nonce}"]')
            assert observed["outcome"] == "MARKER_VISIBLE"
            assert observed["document_http_status"] == 200
            assert set(observed) == {"source", "scope", "observed_at", "document_http_status", "outcome", "metrics"}
            assert nonce not in json.dumps(observed) and origin not in json.dumps(observed)
            assert check("main .absent")["outcome"] == "MARKER_MISSING"
            assert check("[") is None
            assert popup.locator("#evidence").is_hidden()
            tab.evaluate("history.pushState({}, '', '/another-view')")
            spa = check()
            assert spa["outcome"] == "RENDERED" and spa["document_http_status"] is None
            assert all(spa["metrics"][key] is None for key in ("dom_ms", "load_ms", "ttfb_ms"))
            assert len(requests) == before
        finally:
            tab.context.clear_cookies()
            server.shutdown()
            thread.join(timeout=5)


@pytest.mark.parametrize("status, body, outcome", [
    (200, "<form id=challenge-form>Checking your browser</form>", "CHALLENGE_REQUIRED"),
    (200, "<main><input type=password></main>", "AUTHENTICATION_REQUIRED"),
    (200, "<main><input autocomplete=one-time-code></main>", "AUTHENTICATION_REQUIRED"),
    (200, "<main aria-busy=true>Loading the requested content</main>", "LOADING"),
    (200, "<main><h1>Page not found</h1></main>", "ERROR_HEADING"),
    (200, "<main><h1 hidden>Page not found</h1><p>Current application dashboard</p></main>", "RENDERED"),
    (200, "<main hidden>Private application dashboard</main>", "INCONCLUSIVE"),
    (200, "<header><input type=password></header><main>Publicly visible application dashboard</main>", "RENDERED"),
    (301, "Moved", "REDIRECT_OR_OTHER_3XX"),
    (302, "Found", "REDIRECT_OR_OTHER_3XX"),
    (401, "Please sign in", "AUTHENTICATION_REQUIRED"),
    (403, "Access denied", "ACCESS_RESTRICTED"),
    (404, "Missing", "HTTP_ERROR"),
    (429, "Too many requests", "RATE_LIMITED"),
    (503, "Unavailable", "HTTP_ERROR"),
])
def test_companion_classifies_only_observed_document(companion, status, body, outcome):
    tab, _, check = companion
    url = "https://document.invalid/"
    tab.route(url, lambda route: route.fulfill(status=status, content_type="text/html", body=body), times=1)
    tab.goto(url)
    result = check()
    assert result["outcome"] == outcome
    assert result["document_http_status"] == status


@contextmanager
def gated_session_server():
    """Only the test user signs in. The extension never sees the code or session."""
    code = secrets.token_hex(8)
    session = secrets.token_hex(24)
    visits = []

    class Portal(BaseHTTPRequestHandler):
        def respond(self, status, html):
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b'<link rel="icon" href="data:,">' + html)

        def do_GET(self):
            visits.append(("GET", self.path))
            if self.headers.get("Cookie") != f"lab={session}":
                self.respond(401, b"""<main><h1>Verify your identity</h1>
                    <form method="post" action="/session"><input name="code" autocomplete="one-time-code">
                    <button>Continue</button></form></main>""")
            elif self.path == "/api/summary":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"count":7}')
            elif self.path == "/private":
                self.respond(200, b"""<main aria-busy="true"></main><script>
                    fetch('/api/summary').then(r => r.json()).then(({count}) => {
                      const main = document.querySelector('main');
                      main.textContent = 'Private course summary for local student: ' + count;
                      main.id = 'student-ready';
                      main.removeAttribute('aria-busy');
                    });
                    </script>""")
            else:
                self.respond(404, b"Unknown")

        def do_POST(self):
            visits.append(("POST", self.path))
            form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            if self.path != "/session" or form.get("code") != [code]:
                self.respond(403, b"Invalid code")
                return
            self.send_response(303)
            self.send_header("Set-Cookie", f"lab={session}; Path=/; HttpOnly; SameSite=Strict")
            self.send_header("Location", "/private")
            self.end_headers()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Portal) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/private", code, visits
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.fixture
def session_site():
    with gated_session_server() as site:
        yield site


@pytest.fixture
def dashboard(companion):
    """Serve the checkout's UI with intercepted bootstrap calls and no external network."""
    tab, _, _ = companion
    cdp = tab.context.browser.new_browser_cdp_session()
    def tab_ids():
        return {item["targetId"] for item in
                cdp.send("Target.getTargets", {"filter": [{"type": "tab"}]})["targetInfos"]}
    before = tab_ids()
    page = tab.context.new_page()
    [target] = tab_ids() - before
    # Only the exact newly created dashboard tab can receive this permission.
    page._toolbar_target = target
    cdp.detach()
    static = EXTENSION.parent / "app" / "static"
    requests = []

    def serve(route):
        path = urlsplit(route.request.url).path
        requests.append((route.request.method, path))
        if path.startswith("/api/"):
            route.fulfill(json={})
            return
        file = static / ("index.html" if path == "/" else Path(path).name)
        if file.is_file() and (path == "/" or path == "/static/" + file.name):
            mime = "application/javascript" if file.suffix == ".js" else mimetypes.guess_type(file.name)[0]
            route.fulfill(path=file, content_type=mime)
        else:
            route.abort()

    page.route("**/*", serve)
    page.goto("http://127.0.0.1:39877/", wait_until="networkidle")
    page.locator("#companion-import summary").click()
    tab.bring_to_front()
    requests.clear()
    try:
        yield page, requests
    finally:
        page.close()
        tab.bring_to_front()


def test_signed_in_view_download_and_local_import(companion, session_site, dashboard):
    tab, popup, check = companion
    url, code, visits = session_site
    page, requests = dashboard
    tab.goto(url)
    denied = check("#student-ready")
    assert denied["outcome"] == "AUTHENTICATION_REQUIRED" and denied["document_http_status"] == 401
    tab.locator("input").fill(code)
    tab.get_by_role("button", name="Continue").click()
    expect(tab.locator("#student-ready")).to_contain_text("local student: 7")
    assert visits == [("GET", "/private"), ("POST", "/session"), ("GET", "/private"), ("GET", "/api/summary")]
    before = visits.copy()
    result = check("#student-ready")
    assert result["document_http_status"] == 200 and result["outcome"] == "MARKER_VISIBLE"
    assert result["metrics"]["resources"]["api"] == 1
    assert result["metrics"]["resources"]["ok"] >= 1
    assert result["metrics"]["load_ms"] is not None
    popup.locator("summary").click()
    with popup.expect_download(timeout=5000) as download:
        popup.locator("#save").click()
    assert download.value.suggested_filename == "portal-observation.json"
    saved = download.value.path()
    assert json.loads(saved.read_text()) == result
    assert all(word not in saved.read_text() for word in (code, url, "student", "Cookie", "lab="))
    assert visits == before
    page.bring_to_front()
    previous = page.locator("#results").inner_html()
    page.locator("#companion-file").set_input_files(saved)
    output = page.locator("#companion-observation")
    expect(output).to_contain_text("Observed view · Requested element visible · Document HTTP 200")
    expect(output).to_contain_text("1 fetch/XHR")
    assert page.locator("#results").inner_html() == previous
    assert page.evaluate("lastReport === null")
    assert "portal_validator_companion" not in page.evaluate("JSON.stringify([sessionStorage,localStorage])")
    assert not requests
    channel = os.environ.get("PV_COMPANION_CHANNEL", "chromium")
    directory = os.environ.get("PV_COMPANION_EVIDENCE")
    if directory:
        destination = Path(directory) / channel
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "verified.json").write_text(json.dumps({
            "channel": channel, "version": tab.context.browser.version, "profile": "disposable",
            "login": denied, "signed_in": result, "session_api": "rendered",
            "extra_portal_requests": len(visits) - len(before), "import_requests": len(requests),
            "dashboard_results_unchanged": True,
        }, indent=2))
        popup.locator("#evidence").screenshot(path=destination / "popup.png")
    for width in (1366, 390):
        page.set_viewport_size({"width": width, "height": 920})
        panel = page.locator("#companion-import")
        assert panel.evaluate("(node) => node.scrollWidth <= node.clientWidth + 1")
        if directory:
            panel.screenshot(path=destination / f"import-{width}.png")
    page.locator("#companion-clear").click()
    expect(output).to_be_empty()
    assert not requests and visits == before
    tab.context.clear_cookies()


def test_local_import_rejects_untrusted_or_inconsistent_observations(dashboard):
    page, requests = dashboard
    entry = {"source": "portal_validator_companion", "scope": "current_view",
             "observed_at": "2026-12-25T18:01:01.000Z", "document_http_status": None, "outcome": "RENDERED"}
    picker = page.locator("#companion-file")
    output = page.locator("#companion-observation")

    def load(raw):
        picker.set_input_files({"name": "example.json", "mimeType": "application/json", "buffer": raw.encode()})

    load(json.dumps(entry))
    expect(output).to_contain_text("Document HTTP unavailable")
    invalid = [json.dumps({**entry, **bad}) for bad in (
        {"source": "something_else"}, {"scope": "every_page"}, {"url": "sensitive"},
        {"observed_at": "2026-02-30T18:01:01.000Z"}, {"observed_at": None},
        {"outcome": "<img src=x onerror=alert(1)>"}, {"outcome": "constructor"},
        {"outcome": "HTTP_ERROR"}, {"document_http_status": 401}, {"document_http_status": 429},
        {"document_http_status": 502}, {"document_http_status": "200"}, {"document_http_status": 200.2},
        {"document_http_status": 600}, {"document_http_status": False},
    )]
    invalid += ["[]", "null", "{", " " * 1025 + json.dumps(entry),
                '{"scope":"sensitive",' + json.dumps(entry)[1:]]
    for raw in invalid:
        load(raw)
        expect(output).to_have_text("Invalid observation. Choose an unchanged companion JSON file.")
        assert picker.input_value() == ""
    assert not requests and page.evaluate("lastReport === null")


def test_optional_hostname_and_link_counts(companion, dashboard):
    tab, popup, check = companion
    page, requests = dashboard
    # Same policy as a real user click, with only an intercepted .invalid page.
    url = "https://document.invalid/private?secret=never-export"
    body = """<main id="ready">This protected view has finished loading.
        <a href="/first">Visible link</a><a href="/second" style="opacity:0">Invisible</a>
        <a href="/third" hidden>Hidden</a><a href="mailto:nobody@example.invalid">Email</a>
        <a href="javascript:void(0)">Not HTTP</a><a href="https://other.invalid/">External</a></main>"""
    tab.route(url, lambda route: route.fulfill(status=200, content_type="text/html", body=body), times=1)
    tab.goto(url)
    popup.locator("#site").evaluate("(el) => el.checked = true")
    try:
        report = check("#ready")
    finally:
        popup.locator("#site").evaluate("(el) => el.checked = false")
    assert report["hostname"] == "document.invalid"
    assert report["metrics"]["links"] == 4 and report["metrics"]["visible_links"] == 2
    assert all(value not in json.dumps(report) for value in ("never-export", "/private", "other.invalid", "Visible link"))
    output = page.locator("#companion-observation")

    def load(value):
        page.locator("#companion-file").set_input_files({
            "name": "local.json", "mimeType": "application/json", "buffer": json.dumps(value).encode(),
        })

    load(report)
    expect(output).to_contain_text("Reported host document.invalid")
    expect(output).to_contain_text("2/4 visible web links")
    for bad in [{"visible_links": 10}, {"load_ms": -1}, {"links": False}, {"href": "hidden"},
                {"resources": {**report["metrics"]["resources"], "unknown": 20}}]:
        load({**report, "metrics": {**report["metrics"], **bad}})
        expect(output).to_contain_text("Invalid observation")
    load({**report, "hostname": "document.invalid/private"})
    expect(output).to_contain_text("Invalid observation")
    assert not requests and page.evaluate("lastReport === null")


def test_interstitial_cannot_pass_a_visible_selector(companion):
    tab, _, check = companion
    url = "https://document.invalid/"
    tab.route(url, lambda route: route.fulfill(content_type="text/html", body=(
        "<main><h1>Performing security verification</h1><a href='/'>Information</a></main>"
    )), times=1)
    tab.goto(url)
    result = check("main")
    assert result["outcome"] == "CHALLENGE_REQUIRED"
    assert result["metrics"]["visible_links"] == 1


def _action_for(page, popup):
    page.bring_to_front()
    session = page.context.browser.new_browser_cdp_session()
    session.send("Extensions.triggerAction", {
        "id": urlsplit(popup.url).hostname, "targetId": page._toolbar_target,
    })
    session.detach()
    popup.reload()
    expect(popup.locator("#pair")).to_be_visible()
    expect(popup.locator("#origin")).to_have_text(urlsplit(page.url).scheme + "://" + urlsplit(page.url).netloc)


def _connect(tab, popup, page):
    page.locator("#companion-pair").click()
    _action_for(page, popup)
    popup.locator("#pair").evaluate("(button) => button.click()")
    expect(page.locator("#companion-pair")).to_have_text("Disconnect companion")
    expect(popup.locator("#unpair")).to_be_visible()
    tab.bring_to_front()
    popup.reload()
    expect(popup.locator("#send")).to_be_checked()


def _disconnect(popup):
    popup.locator("#unpair").evaluate("(button) => button.click()")
    expect(popup.locator("#unpair")).to_be_hidden()


def test_automatic_handoff_only_to_paired_document(companion, dashboard, session_site):
    tab, popup, check = companion
    page, requests = dashboard
    url, code, visits = session_site
    tab.goto(url)
    # Granting the WebExtension permission alone cannot pair an idle dashboard.
    _action_for(page, popup)
    popup.locator("#pair").evaluate("(button) => button.click()")
    expect(popup.locator("#connection")).to_contain_text("Pairing unavailable")
    page.locator("#companion-pair").click()
    popup.locator("#pair").evaluate("(button) => button.click()")
    expect(page.locator("#companion-pair")).to_have_text("Disconnect companion")
    expect(popup.locator("#unpair")).to_be_visible()
    tab.bring_to_front()
    popup.reload()
    expect(popup.locator("#send")).to_be_checked()
    output = page.locator("#companion-observation")
    original = page.locator("#results").inner_html()
    denied = check("#student-ready")
    assert denied["outcome"] == "AUTHENTICATION_REQUIRED"
    expect(output).to_contain_text("Sign-in appears required")
    expect(popup.locator("#delivery")).to_contain_text("Received")
    tab.locator("input").fill(code)
    tab.get_by_role("button", name="Continue").click()
    expect(tab.locator("#student-ready")).to_contain_text("local student: 7")
    before = visits.copy()
    popup.locator("#send").evaluate("(el) => el.checked = false")
    assert check("#student-ready")["outcome"] == "MARKER_VISIBLE"
    expect(output).to_contain_text("Sign-in appears required")
    expect(popup.locator("#delivery")).to_be_empty()
    popup.locator("#send").evaluate("(el) => el.checked = true")
    result = check("#student-ready")
    expect(output).to_contain_text("Companion delivery")
    expect(output).to_contain_text("Requested element visible")
    expect(output).to_contain_text("1 fetch/XHR")
    assert code not in output.inner_text() and "/private" not in output.inner_text()
    assert page.locator("#results").inner_html() == original and page.evaluate("lastReport === null")
    stored = popup.evaluate("chrome.storage.session.get(null)")
    assert list(stored) == ["portalReceiver"]
    assert set(stored["portalReceiver"]) == {"id", "origin", "nonce", "expires"}
    assert not popup.evaluate("chrome.storage.local.get(null)") and not popup.evaluate("chrome.storage.sync.get(null)")
    assert not requests and visits == before
    directory = os.environ.get("PV_COMPANION_EVIDENCE")
    if directory:
        channel = os.environ.get("PV_COMPANION_CHANNEL", "chromium")
        destination = Path(directory) / channel
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "delivery.json").write_text(json.dumps({
            "channel": channel, "version": tab.context.browser.version, "profile": "disposable",
            "source": "controlled_loopback_session", "blocked": denied, "signed_in": result,
            "dashboard_acknowledged": True, "manual_file_transfer": False, "unchanged_automated_report": True,
            "extra_dashboard_requests": len(requests), "extra_portal_requests": len(visits) - len(before),
        }, indent=2))
        popup.locator("body").screenshot(path=destination / "delivery-popup.png")
        page.locator("#companion-import").screenshot(path=destination / "delivery-dashboard.png")
    page.locator("#companion-pair").evaluate("(button) => button.click()")
    page.locator("#companion-clear").evaluate("(button) => button.click()")
    assert check("#student-ready")["outcome"] == "MARKER_VISIBLE"
    expect(popup.locator("#delivery")).to_contain_text("unconfirmed")
    expect(output).to_be_empty()
    assert not popup.evaluate("chrome.storage.session.get(null)")
    assert not requests and visits == before
    tab.context.clear_cookies()


def test_receiver_rejects_stale_duplicate_foreign_and_invalid_data(companion, dashboard):
    tab, popup, check = companion
    page, requests = dashboard
    url = "https://document.invalid/"
    tab.route(url, lambda route: route.fulfill(content_type="text/html",
              body="<main id=done>Protected local observation for testing</main>"), times=1)
    tab.goto(url)
    _connect(tab, popup, page)
    report = check("main")
    output = page.locator("#companion-observation")
    expect(output).to_contain_text("Companion delivery")
    page.locator("#companion-clear").evaluate("(button) => button.click()")
    expect(output).to_be_empty()
    accepted = page.evaluate(r"""data => {
        const host = document.getElementById('companion-import');
        const nonce = host.dataset.pvReceiver;
        const fresh = new Date().toISOString();
        const send = (id, observation) => !host.dispatchEvent(new CustomEvent("pv-observation", {
          detail: id + "\n" + JSON.stringify(observation), cancelable: true
        }));
        return [send(nonce, data), send('foreign', {...data, observed_at:fresh}),
            send(nonce, {...data, observed_at:new Date(Date.now()-60000).toISOString()}),
            send(nonce, {...data, observed_at:new Date(Date.now()+60000).toISOString()}),
            send(nonce, {...data, observed_at:fresh, url:'private'}),
            send(nonce, {...data, observed_at:fresh, hostname:'x'.repeat(1100)})];
    }""", report)
    assert accepted == [False] * 6
    expect(output).to_be_empty()
    _disconnect(popup)
    expect(page.locator("#companion-pair-state")).to_have_text("Pairing is off.")
    assert not requests and not popup.evaluate("chrome.storage.session.get(null)")


def test_dashboard_reload_and_expiration_revoke_delivery(companion, dashboard):
    tab, popup, check = companion
    page, _ = dashboard
    url = "https://document.invalid/"
    tab.route(url, lambda route: route.fulfill(content_type="text/html",
              body="<main>Local observation after dashboard reload</main>"), times=1)
    tab.goto(url)
    _connect(tab, popup, page)
    page.reload(wait_until="networkidle")
    # The old URL and same origin do not authorize a replacement document.
    assert check()["outcome"] in {"RENDERED", "INCONCLUSIVE"}
    expect(popup.locator("#delivery")).to_contain_text("unconfirmed")
    expect(page.locator("#companion-observation")).to_be_empty()
    assert not popup.evaluate("chrome.storage.session.get(null)")
    page.locator("#companion-import summary").evaluate("(el) => el.click()")
    page.locator("#companion-pair").evaluate("(button) => button.click()")
    expect(page.locator("#companion-pair")).to_have_text("Cancel pairing")
    page.evaluate("Date.now = () => 4102444800000")
    assert page.evaluate("""() => {
        const h = document.getElementById('companion-import');
        return h.dispatchEvent(new CustomEvent('pv-pair', {detail: h.dataset.pvPending, cancelable: true}));
    }""")
    expect(page.locator("#companion-observation")).to_be_empty()


def test_pairing_denies_plaintext_origin_or_replaced_tab(companion, dashboard):
    tab, popup, check = companion
    page, requests = dashboard
    page.goto("http://untrusted.invalid/", wait_until="networkidle")
    assert page.locator("#companion-pair").is_hidden()
    assert page.locator("#companion-pair-state").text_content().startswith("Open the dashboard directly")
    page.goto("https://trusted.invalid/", wait_until="networkidle")
    page.locator("#companion-import summary").click()
    _connect(tab, popup, page)
    # A second origin cannot acquire the paired document's receiver by
    # displaying the same UI, even if the tab ID is retained.
    page.goto("https://other.invalid/", wait_until="networkidle")
    requests.clear()
    url = "https://document.invalid/"
    tab.route(url, lambda route: route.fulfill(content_type="text/html",
              body="<main>Local private data that must never leave this view</main>"), times=1)
    tab.goto(url)
    assert check()["outcome"] == "RENDERED"
    expect(popup.locator("#delivery")).to_contain_text("unconfirmed")
    expect(page.locator("#companion-observation")).to_be_empty()
    assert not requests
    assert not popup.evaluate("chrome.storage.session.get(null)")
