"""Opt-in journey checks. Default to Windows Chrome and Edge, or set PV_JOURNEY_BROWSERS."""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from app import journeys, security


pytestmark = pytest.mark.skipif(sys.platform != "win32" and not os.environ.get("PV_JOURNEY_BROWSERS"),
                                reason="Supply an explicit local browser list outside Windows")


@pytest.fixture
def local_site(monkeypatch):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def respond(self, status=200, body=b"", *, mime="text/html", challenge=False):
            requests.append((self.command, self.path))
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            if challenge:
                self.send_header("cf-mitigated", "challenge")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            self.respond(200 if self.path == "/library" else 404)

        def do_POST(self):
            self.respond(405)

        def do_GET(self):
            if self.path == "/challenge":
                self.respond(403, b"<title>Access check</title><p>Check required</p>", challenge=True)
            elif self.path == "/api/summary":
                self.respond(200, b'{"count":7}', mime="application/json")
            elif self.path in {"/", "/guard"}:
                page = b"""<!doctype html><html lang="en"><title>Local course catalogue</title>
                    <link rel="icon" href="data:,"><main style="min-height:1800px">
                    <h1>Local course catalogue</h1><a href="/library">Library</a>
                    <label>Search <input id="query" type="search"></label>
                    <button type="button" id="lookup">Look up</button>
                    <button type="button" id="danger">Delete account</button>
                    <script>
                    document.querySelector('#lookup').onclick = async () => {
                      if (!document.querySelector('#query').value) return;
                      const data = await (await fetch('/api/summary')).json();
                      const result = document.createElement('p');
                      result.id = 'ready';
                      result.textContent = 'Dashboard courses ' + data.count;
                      document.querySelector('main').append(result);
                    };
                    document.querySelector('#danger').onclick = () => location.href = '/unexpected';
                    </script></main>"""
                if self.path == "/guard":
                    page += b"<script>fetch('/api/read',{method:'POST'}).catch(()=>{})</script>"
                self.respond(200, page)
            else:
                self.respond(404)

        def log_message(self, *args):
            pass

    async def local_dns(host, allow_private):
        assert host == "journey.test"
        return ["127.0.0.1"]

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        monkeypatch.setattr(journeys, "resolve_and_validate", local_dns)
        monkeypatch.setattr(security, "ALLOWED_PORTS", {*security.ALLOWED_PORTS, server.server_port})
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://journey.test:{server.server_port}", requests
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.mark.parametrize("browser", os.environ.get("PV_JOURNEY_BROWSERS", "chrome,edge").split(","))
@pytest.mark.parametrize("headed", [True, False] if os.environ.get("PV_TEST_HEADLESS") == "1" else [True])
@pytest.mark.parametrize("scenario", ["dynamic", "challenge", "restricted_control", "write_blocked"])
@pytest.mark.asyncio
async def test_installed_headed_journey(local_site, browser, scenario, headed):
    origin, requests = local_site
    path = {"challenge": "/challenge", "write_blocked": "/guard"}.get(scenario, "/")
    steps = [
        {"action": "fill", "selector": "#query", "value": "private-test-query"},
        {"action": "click", "selector": "#lookup"},
        {"action": "wait_for", "selector": "#ready"},
        {"action": "scroll", "pixels": 200},
        {"action": "links"},
    ]
    assertions = [
        {"kind": "dom", "selector": "#ready", "contains": "Dashboard courses 7"},
        {"kind": "api", "path": "/api/summary", "expected_status": 200},
        {"kind": "json", "path": "/api/summary", "json_pointer": "/count", "equals": 7},
    ]
    if scenario == "restricted_control":
        steps = [{"action": "click", "selector": "#danger"}, {"action": "links"}]
        assertions = []
    if scenario == "write_blocked":
        steps = assertions = []
    config = journeys.Journey(target=origin + path, browser=browser, headed=headed, steps=steps, assertions=assertions,
                              step_timeout_ms=7000, total_timeout_ms=30000)
    report = await journeys.run_journey(config)
    assert report["headed"] is headed and report["browser"] == browser
    serialized = json.dumps(report, indent=2)
    assert all(value not in serialized for value in ("private-test-query", "#ready", "Dashboard courses", origin))
    if directory := os.environ.get("PV_JOURNEY_EVIDENCE"):
        folder = Path(directory) / browser
        folder.mkdir(parents=True, exist_ok=True)
        name = scenario if headed else f"{scenario}-headless"
        (folder / f"{name}.json").write_text(serialized, encoding="utf-8")
    assert report["reason"] is None, report
    assert report["browser_identity"]["actual"] == ("msedge" if browser == "edge" else browser)
    assert report["browser_identity"]["headless"] is not headed
    assert report["browser_identity"]["fallback"] is False
    assert report["browser_identity"]["version"]
    if scenario == "dynamic":
        assert report["outcome"] == "PASS", report
        assert report["coverage"] == {"PASS": 6}
        assert [item["outcome"] for item in report["assertions"]] == ["PASS"] * 3
        assert report["steps"][-1]["links"][0]["outcome"] == "PASS"
        assert requests == [("GET", "/"), ("GET", "/api/summary"), ("HEAD", "/library")]
    elif scenario == "challenge":
        assert report["outcome"] == "RESTRICTED"
        assert report["steps"][0]["reason"] == "CHALLENGE_REQUIRED"
        assert report["coverage"] == {"RESTRICTED": 1, "NOT_TESTED": 5}
        assert all(item["outcome"] == "NOT_TESTED" for item in report["assertions"])
        assert requests == [("GET", "/challenge")]
    elif scenario == "restricted_control":
        assert report["outcome"] == "INCONCLUSIVE"
        assert report["steps"][1]["reason"] == "POLICY_BLOCKED"
        assert report["coverage"] == {"PASS": 1, "NOT_TESTED": 2}
        assert requests == [("GET", "/")]
    else:
        assert report["outcome"] == "INCONCLUSIVE"
        assert report["network"]["blocked"] == {"POLICY_BLOCKED": 1}
        assert requests == [("GET", "/guard")]
