"""Opt-in local browser policy checks. The only listener is a disposable loopback fixture."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from threading import Thread

import pytest

from app import journeys, security


@pytest.mark.asyncio
@pytest.mark.parametrize("browser", os.environ.get("PV_JOURNEY_BROWSERS", "chromium,firefox,webkit").split(","))
@pytest.mark.parametrize("scenario", ["redirect", "resource"])
async def test_guard_blocks_unapproved_origin(browser, scenario, monkeypatch):
    receipts, lookups = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            receipts.append(self.path)
            body, redirect = b"", None
            if self.path == "/redirect":
                redirect = "/next"
            elif self.path == "/next":
                redirect = destination
            elif self.path == "/resource":
                body = (f'<!doctype html><html lang="en"><title>Private fixture</title><link rel="icon" href="data:,">'
                        f'<main><h1>Dedicated validation policy fixture</h1><img alt="test" src="{destination}">'
                        '</main></html>').encode()
            self.send_response(302 if redirect else 200)
            if redirect:
                self.send_header("Location", redirect)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    async def resolve_fixture(host, allow_private):
        lookups.append(host)
        assert host == "journey.test" and not allow_private
        return ["127.0.0.1"]

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        origin = f"http://journey.test:{server.server_port}"
        destination = f"http://127.0.0.1:{server.server_port}/unapproved"
        monkeypatch.setattr(security, "ALLOWED_PORTS", {*security.ALLOWED_PORTS, server.server_port})
        monkeypatch.setattr(journeys, "resolve_and_validate", resolve_fixture)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = await journeys.run_journey(journeys.Journey(
                target=origin + "/" + scenario, browser=browser, headed=False,
                browser_fallback=True, step_timeout_ms=7000, total_timeout_ms=30000,
            ))
        finally:
            server.shutdown()
            thread.join(timeout=5)

    assert result["browser_identity"]["actual"] == ("msedge" if browser == "edge" else browser)
    assert len(result["browser_identity"]["attempts"]) == 1, result
    assert result["outcome"] == "INCONCLUSIVE" and result["reason"] is None, result
    assert result["network"]["blocked"].get("POLICY_BLOCKED"), result
    assert lookups == ["journey.test"]
    assert receipts == (["/redirect", "/next"] if scenario == "redirect" else ["/resource"])
    if directory := os.environ.get("PV_JOURNEY_EVIDENCE"):
        folder = Path(directory) / browser
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"blocked-{scenario}.json").write_text(json.dumps(
            {"report": result, "fixture_receipts": receipts, "approved_dns_lookups": len(lookups)}, indent=2,
        ), encoding="utf-8")
