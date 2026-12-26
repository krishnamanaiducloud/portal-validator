"""Two local HTTPS origins. A separate test driver plays the operator.

This is a workflow test with an ephemeral challenge and a one-use return ticket,
not a certified IdP, an externally delivered factor, or evidence about Udemy.
"""
import asyncio
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest
from playwright.async_api import async_playwright

from app import journeys, security


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario", ["approved", "wrong_factor", "unapproved_endpoint", "no_consent"])
async def test_federated_session(tmp_path, monkeypatch, scenario):
    if not shutil.which("openssl") or (sys.platform.startswith("linux") and not os.getenv("DISPLAY")):
        pytest.skip("Requires OpenSSL and a graphical display")
    async with async_playwright() as pw:
        if not Path(pw.firefox.executable_path).is_file():
            pytest.skip("Requires Playwright Firefox")
    portal, idp = "service.example.invalid", "identity.example.invalid"
    password, factor, ticket, session = [secrets.token_hex(16) for _ in range(4)]
    hits = Counter()
    issued = set()
    secrets_used = [password, factor, ticket, session]
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", str(key), "-out", str(cert), "-subj", "/CN=" + portal,
        "-addext", f"subjectAltName=DNS:{portal},DNS:{idp}",
    ], check=True, capture_output=True)
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(cert))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def view(self, html, status=200, cookie=None):
            data = ('<!doctype html><html lang="en"><title>Identity test</title><link rel="icon" href="data:,">'
                    '<main>' + html + '</main></html>').encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if cookie:
                self.send_header("Set-Cookie", cookie + "; Secure; HttpOnly; SameSite=Lax; Path=/")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            host = self.headers["Host"].split(":")[0]
            url = urlsplit(self.path)
            hits["GET " + url.path] += 1
            if host == portal and url.path == "/start":
                # The portable request guard explicitly sends an empty header.
                if self.headers.get("Cookie"):
                    hits["unexpected session"] += 1
                    return self.view("Unexpected session", 403)
                return self.view(f'<h1>Sign in</h1><a id="begin" href="{identity}/access">Use organization account</a>')
            if host == idp and url.path == "/access":
                return self.view('<h1>Account</h1><form method="post" action="/login">'
                                 '<label>Local password<input name="value" type="password"></label>'
                                 '<button id="next">Continue</button></form>')
            if host == portal and url.path == "/callback":
                if ticket in issued and parse_qs(url.query).get("code") == [ticket]:
                    issued.remove(ticket)
                    return self.view('<h1 id="returned">Welcome to your private test account</h1>', cookie="sid=" + session)
            if host == portal and url.path == "/account" and self.headers.get("Cookie") == "sid=" + session:
                return self.view('<h1 id="private">Account summary for the local test user</h1>')
            self.view("Session required", 401)

        def do_POST(self):
            assert self.headers["Host"].split(":")[0] == idp
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            value = parse_qs(raw.decode()).get("value")
            hits["POST " + self.path] += 1
            if self.path == "/login" and value == [password]:
                return self.view('<h1>Confirm identity</h1><form method="post" action="/authorize">'
                                 '<label>Test factor<input name="value" autocomplete="one-time-code"></label>'
                                 '<button id="check">Verify</button></form>', cookie="stage=" + session)
            if self.path == "/authorize" and value == [factor] and self.headers.get("Cookie") == "stage=" + session:
                issued.add(ticket)
                return self.view(f'<script>location.replace("{service}/callback?code={ticket}")</script>')
            self.view('<h1>Authentication denied</h1>', 403)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    service = f"https://{portal}:{server.server_port}"
    identity = f"https://{idp}:{server.server_port}"
    monkeypatch.setattr(security, "ALLOWED_PORTS", {*security.ALLOWED_PORTS, server.server_port})

    async def resolve(host, _private):
        if host not in {portal, idp}:
            raise security.DestinationError("NETWORK_ERROR", "Local fixture only")
        return ["127.0.0.1"]

    monkeypatch.setattr(journeys, "resolve_and_validate", resolve)
    real_action = journeys._act

    async def operator(step, page, net, **options):
        if step.action != "login" or not options.get("allow_login"):
            return await real_action(step, page, net, **options)

        async def enter_fixture_values():
            while not net.login:
                await asyncio.sleep(0.02)
            await page.locator("#begin").click()
            await page.locator("input[type=password]").fill(password)
            await page.locator("#next").click()
            await page.locator("input[autocomplete=one-time-code]").fill(
                "invalid" if scenario == "wrong_factor" else factor)
            await page.locator("#check").click()

        task = asyncio.create_task(enter_fixture_values())
        try:
            await real_action(step, page, net, **options)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    monkeypatch.setattr(journeys, "_act", operator)
    endpoints = [identity + "/login"]
    if scenario != "unapproved_endpoint":
        endpoints.append(identity + "/authorize")
    config = journeys.Journey(
        browser="firefox", target=service + "/start", login_endpoints=endpoints,
        login_timeout_ms=12000 if scenario == "approved" else 5500,
        steps=[{"action": "login", "selector": "#returned"}, {"action": "goto", "path": "/account"}],
        assertions=[{"kind": "dom", "path": "/account", "selector": "#private", "contains": "summary"}],
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = await journeys.run_journey(config, allow_login=scenario != "no_consent")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert not any(secret in json.dumps(result) for secret in secrets_used)
    assert hits["unexpected session"] == 0 and hits["GET /start"] == 1
    if not hits["POST /login"] and scenario != "no_consent":
        pytest.fail(json.dumps({"requests": dict(hits), "steps": result["steps"], "network": result["network"]}))
    assert hits["POST /login"] == int(scenario != "no_consent"), result
    assert hits["POST /authorize"] == int(scenario in {"approved", "wrong_factor"}), result
    if scenario == "approved":
        assert hits["GET /callback"] == hits["GET /account"] == 1 and not issued, result
        assert result["steps"][-1]["outcome"] == result["assertions"][0]["outcome"] == "PASS", result
        assert result["outcome"] == "PASS", json.dumps(result["network"])
    else:
        assert hits["GET /account"] == hits["GET /callback"] == 0
        assert result["outcome"] in {"RESTRICTED", "INCONCLUSIVE"}
        assert result["steps"][-1]["outcome"] == result["assertions"][0]["outcome"] == "NOT_TESTED"
    if out := os.getenv("PV_FEDERATED_EVIDENCE"):
        path = Path(out)
        path.mkdir(exist_ok=True, parents=True)
        (path / (scenario + ".json")).write_text(json.dumps({
            "scope": "controlled_two_origin_fixture_test_driver", "counts": dict(hits), "report": result,
        }, indent=2))
