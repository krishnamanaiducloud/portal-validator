"""Controlled headed tests. Run under xvfb-run -a on a Linux CI worker."""
import asyncio
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
from threading import Thread
from urllib.parse import urlsplit

import pytest
from playwright.async_api import async_playwright
from pydantic import ValidationError

from app import journeys, security
from app.journeys import Journey, run_journey


@pytest.mark.parametrize("change", [
    {"target": "file:///path"},
    {"target": "https://account:fixture@example.test/"},
    {"target": "https://site.test/?token=fixture"},
    {"target": "https://site.test/%2564elete"},
    {"target": "https://site.test/?action=transfer"},
    {"steps": [{"action": "goto", "path": "//other.example/"}]},
    {"steps": [{"action": "click", "selector": "button", "value": "forbidden"}]},
    {"steps": [{"action": "evaluate", "script": "window.fetch()"}]},
    {"steps": [{"action": "scroll", "pixels": 0}]},
    {"steps": [{"action": "login", "selector": "#confirmed"}],
     "login_endpoints": ["https://site.test/checkout"]},
    {"steps": [{"action": "login", "selector": "#confirmed"}],
     "login_endpoints": ["http://site.test/login"]},
    {"steps": [{"action": "login", "selector": "#confirmed"}],
     "login_endpoints": ["https://site.test/login?callback=different"]},
    {"steps": [{"action": "login", "selector": "#confirmed"}] * 2},
    {"browser": "custom"},
    {"headless": True},
    {"storage_state": "session.json"},
    {"max_requests": 0},
    {"min_request_interval_ms": 0},
    {"resource_origins": ["https://site.test/path"]},
])
def test_invalid_journey_never_opens_a_browser(change):
    with pytest.raises(ValidationError):
        Journey.model_validate({"target": "https://site.test", **change})


def test_cli_does_not_echo_config_errors(tmp_path, capsys, monkeypatch):
    path = tmp_path / "config.json"
    path.write_text('{"target":"https://site.test","password":"fixture-private"}')
    monkeypatch.setattr(sys, "argv", ["journeys", str(path)])
    assert journeys.main() == 3
    captured = capsys.readouterr()
    assert "fixture-private" not in captured.out + captured.err


@pytest.fixture
def portal(monkeypatch, request, tmp_path):
    tls = getattr(request, "param", False)
    seen = Counter()

    class Handler(BaseHTTPRequestHandler):
        def respond(self, status, body="", headers=None):
            seen[(self.command, urlsplit(self.path).path)] += 1
            self.send_response(status)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            if not headers or "Content-Type" not in headers:
                self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body.encode())))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body.encode())

        def do_HEAD(self):
            self.respond({"/missing": 404, "/locked": 403}.get(self.path, 200))

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.respond(200, '{"ok":true}', {"Content-Type": "application/json"})

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/api/summary":
                return self.respond(200, '{"ok":true,"private":"fixture-private"}', {"Content-Type": "application/json"})
            if path == "/jump":
                return self.respond(302, headers={"Location": "/home"})
            if path == "/denied":
                return self.respond(302, headers={"Location": "/delete"})
            if path == "/challenge":
                return self.respond(200, "<h1>Challenge served to visitors</h1>", {"Cf-Mitigated": "challenge"})
            if path == "/profile-only" and self.headers.get("X-Monitor-Token") != "fixture-authorized":
                return self.respond(403, "<h1>Authenticated visitors only</h1>")
            if path == "/missing":
                return self.respond(404, "<h1>This requested resource was not found</h1>")
            if path == "/style":
                return self.respond(200, "main { min-height: 1400px; }", {"Content-Type": "text/css"})
            extra = {
                "/signin": """<form onsubmit="event.preventDefault()">
                <label>Sign in <input id="password" type="password"></label>
                <button id="login" type="button" onclick="fetch('/login',{method:'POST',body:'fixture-only'})
                .then(r=>r.json()).then(r=>{if(r.ok)this.form.outerHTML='<p id=signed>Signed in successfully</p>'})">
                Sign in</button></form>""",
                "/runtime": "<script>throw new Error('fixture-private')</script>",
                "/background": "<script>fetch('/transfer',{method:'POST'}).catch(()=>{})</script>",
                "/links": '<a href="/missing">Missing</a><a href="/locked">Locked</a><a href="/delete">Delete</a>',
                "/a11y": '<button id="unnamed"></button>',
            }.get(path, "")
            self.respond(200, """<!doctype html><html lang="en"><title>Public course directory</title>
              <link rel="stylesheet" href="/style"><main><h1>Interactive course dashboard</h1>
              <label>Query <input type="search" id="query"></label>
              <button id="lookup" type="button" onclick="if(document.querySelector('#query').value)
              fetch('/api/summary').then(r=>r.json()).then(data=>{if(data.ok){
              location.hash='/overview';document.getElementById('result').innerHTML='<p id=ready>Dashboard loaded</p>'}})">
                Search directory</button><div id="result"></div>
              <button id="danger" onclick="fetch('/commit',{method:'POST'})">Confirm purchase</button>
              <a href="/home">Home</a>""" + extra + "</main></html>")

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls:
        if not shutil.which("openssl"):
            pytest.skip("OpenSSL required for the locally trusted assisted-login fixture")
        cert, key = tmp_path / "test.crt", tmp_path / "test.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=journey-fixture.invalid",
            "-addext", "subjectAltName=DNS:journey-fixture.invalid",
        ], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(cert))
    monkeypatch.setattr(security, "ALLOWED_PORTS", {*security.ALLOWED_PORTS, server.server_port})

    async def localhost(host, _private):
        if host != "journey-fixture.invalid":
            raise security.DestinationError("NETWORK_ERROR", "Local fixture only")
        return ["127.0.0.1"]

    monkeypatch.setattr(journeys, "resolve_and_validate", localhost)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"{'https' if tls else 'http'}://journey-fixture.invalid:{server.server_port}", seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


async def require_headed(engine):
    if sys.platform.startswith("linux") and not os.getenv("DISPLAY"):
        pytest.skip("Use xvfb-run -a for the headed journey tests")
    async with async_playwright() as pw:
        if not Path(getattr(pw, engine).executable_path).is_file():
            pytest.skip("Matching Playwright browser is unavailable")


def test_real_cli_private_report_and_missing_coverage(portal, tmp_path, monkeypatch, capsys):
    asyncio.run(require_headed("chromium"))
    origin, _ = portal
    path, output = tmp_path / "journey.json", tmp_path / "report.json"
    path.write_text(json.dumps({"target": origin + "/home", "assertions": [
        {"kind": "api", "path": "/never-requested"},
    ]}))
    monkeypatch.setattr(sys, "argv", ["journeys", str(path), "--browser", "chromium", "--output", str(output)])
    assert journeys.main() == 2
    assert not capsys.readouterr().out
    assert origin not in output.read_text()
    result = json.loads(output.read_text())
    assert result["outcome"] == "INCONCLUSIVE"
    assert result["assertions"][0]["reason"] == "NOT_OBSERVED"
    if os.name == "posix":
        assert not output.stat().st_mode & 0o077


@pytest.mark.asyncio
@pytest.mark.parametrize("portal", [True], indirect=True)
async def test_https_monitoring_profile_and_no_state_between_browsers(portal, monkeypatch, tmp_path):
    await require_headed("firefox")
    origin, _ = portal
    profiles = tmp_path / "profiles.json"
    profiles.write_text(json.dumps({"lab": {
        "origin": origin, "header_env": {"X-Monitor-Token": "PV_TEST_PROFILE"}, "readiness_selector": "#query",
    }}))
    monkeypatch.setenv("MONITORING_PROFILES_FILE", str(profiles))
    monkeypatch.setenv("PV_TEST_PROFILE", "fixture-authorized")
    target = origin + "/profile-only"
    result = await run_journey(Journey(target=target, browser="firefox", monitoring_profile="lab"))
    assert result["outcome"] == "PASS", result
    assert "fixture-authorized" not in json.dumps(result)
    denied = await run_journey(Journey(target=target, browser="firefox"))
    assert denied["outcome"] == "RESTRICTED"
    assert denied["steps"][0]["classification"] == "FORBIDDEN"


@pytest.mark.asyncio
@pytest.mark.parametrize("browser", ["chromium", "firefox"])
async def test_dynamic_forms_rendering_spa_links_resources_and_assertions(portal, browser):
    await require_headed(browser)
    origin, seen = portal
    config = Journey(target=origin + "/jump", browser=browser, steps=[
        {"action": "fill", "selector": "#query", "value": "fixture-private"},
        {"action": "click", "selector": "#lookup"}, {"action": "wait_for", "selector": "#ready"},
        {"action": "scroll", "pixels": 480}, {"action": "links"},
    ], assertions=[
        {"kind": "api", "path": "/api/summary", "expected_status": 200},
        {"kind": "json", "path": "/api/summary", "json_pointer": "/ok", "equals": True},
        {"kind": "dom", "path": "/home#/overview", "selector": "#ready", "contains": "Dashboard loaded"},
    ])
    report = await run_journey(config)
    assert "fixture-private" not in json.dumps(report)
    # Firefox can report its own bounce-tracker warning after a redirect.
    assert report["outcome"] in {"PASS", "WARNING"}, report
    assert not report["network"]["javascript"].get("uncaught")
    assert report["coverage"] == {"PASS": 6}
    assert [item["outcome"] for item in report["assertions"]] == ["PASS"] * 3
    assert report["steps"][-1]["links"][0]["outcome"] == "PASS"
    assert report["network"]["http_status"]["resource"]["200"] >= 1
    assert report["network"]["redirects_observed"] == 1
    assert report["steps"][0]["performance_ms"]["dom_content_loaded"] is not None
    assert seen[("GET", "/api/summary")] == seen[("HEAD", "/home")] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("path,steps,outcome", [
    ("/challenge", [{"action": "click", "selector": "#lookup"}], "RESTRICTED"),
    ("/missing", [], "FAIL"),
    ("/runtime", [], "FAIL"),
    ("/a11y", [], "WARNING"),
    ("/links", [{"action": "links"}], "FAIL"),
    ("/home", [{"action": "click", "selector": "#danger"}], "INCONCLUSIVE"),
    ("/denied", [], "INCONCLUSIVE"),
    ("/background", [], "INCONCLUSIVE"),
])
async def test_headed_outcomes_and_mutation_safety(portal, path, steps, outcome):
    await require_headed("chromium")
    origin, seen = portal
    report = await run_journey(Journey(target=origin + path, steps=steps))
    assert report["outcome"] == outcome, report
    assert "fixture-private" not in json.dumps(report)
    assert not any(method == "POST" or path == "/delete" for method, path in seen)
    if path == "/challenge":
        assert report["steps"][1]["outcome"] == "NOT_TESTED"
    if path == "/links":
        assert [row["outcome"] for row in report["steps"][1]["links"]] == [
            "PASS", "FAIL", "RESTRICTED", "NOT_TESTED",
        ]


@pytest.mark.asyncio
@pytest.mark.parametrize("portal", [True], indirect=True)
async def test_assisted_login_requires_consent_exact_post_and_fresh_session(portal, monkeypatch):
    await require_headed("firefox")
    origin, seen = portal
    config = Journey(target=origin + "/signin", browser="firefox", login_timeout_ms=5000,
                     login_endpoints=[origin + "/login"], steps=[{"action": "login", "selector": "#signed"}])
    denied = await run_journey(config)
    assert denied["steps"][-1]["reason"] == "LOGIN_NOT_AUTHORIZED"
    assert seen[("POST", "/login")] == 0
    act = journeys._act

    async def simulate_operator(step, page, net, **options):
        # A separate test driver acts as the operator. Production code only
        # waits for the marker and never reads or handles the typed value.
        async def click_sign_in():
            while not net.login:
                await asyncio.sleep(0.02)
            await page.locator("#password").fill("fixture-private")
            await page.locator("#login").click()

        task = asyncio.create_task(click_sign_in())
        try:
            await act(step, page, net, **options)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    monkeypatch.setattr(journeys, "_act", simulate_operator)
    result = await run_journey(config, allow_login=True)
    assert result["outcome"] == "PASS", result
    assert seen[("POST", "/login")] == 1
    assert "fixture-private" not in json.dumps(result)
