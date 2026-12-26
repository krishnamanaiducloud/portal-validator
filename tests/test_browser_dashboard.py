"""Exercise the full dashboard and retained-job API against a private dynamic origin."""
import json
import os
from pathlib import Path
import socket
from threading import Thread
import time

from playwright.sync_api import expect, sync_playwright
import pytest
import uvicorn

from app import main
from test_dashboard_auth import credentials, isolated, secure, users
from test_public_access_scan import public_access_site


def test_private_browser_comparison(monkeypatch, public_access_site, secure, credentials):
    target, handler = public_access_site
    evidence = os.environ.get("PV_COMPARISON_EVIDENCE")
    if evidence:
        directory = Path(evidence)
        directory.mkdir(parents=True, exist_ok=True)

    def serve(self):
        handler.receipts[("GET", self.path)] += 1
        if self.path == "/api/status":
            payload, content = b'{"ready":true}', "application/json"
        else:
            # Deliberate compatibility fixture. No actual browser defect inferred.
            payload, content = b"""<!doctype html><html lang="en"><title>Training catalogue</title>
            <link rel="icon" href="data:,"><main><h1>Course list</h1><p>Learn about web development.</p>
            <button style="width:35px;height:30px"></button><a href="/catalog">Course details</a>
            <output id="state"></output></main><script>
              fetch('/api/status').then(r=>r.json()).then(data=>{
                if(data.ready) document.querySelector('output').textContent = 'Loaded';
                if(!navigator.userAgent.includes('Firefox/')) document.querySelector('main').id='ready';
              });
            </script></html>""", "text/html"
        self.send_response(200)
        self.send_header("Content-Type", content)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    monkeypatch.setattr(handler, "do_GET", serve)
    with socket.socket() as sock, sync_playwright() as pw:
        if not all(Path(getattr(pw, engine).executable_path).is_file() for engine in main.BROWSER_ENGINES):
            pytest.skip("Three managed browsers required")
        sock.bind(("127.0.0.1", 0))
        address = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(main.app, proxy_headers=False, access_log=False, log_config=None))
        thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            until = time.monotonic() + 12
            while not server.started and thread.is_alive() and time.monotonic() < until:
                time.sleep(.02)
            assert server.started
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page(http_credentials={"username": "manager", "password": credentials["manager"][0]},
                                    viewport={"width": 1440, "height": 1000})
            errors = []
            page.on("pageerror", lambda e: errors.append(type(e).__name__))
            page.goto(address)
            page.locator("#target").fill(target + "/")
            page.locator("#private-network").check()
            page.locator("#links").uncheck()
            page.locator("#health-settings summary").click()
            expect(page.locator("#browser-inventory")).to_contain_text("Detected on scanner host")
            page.locator("#service-status").uncheck()
            page.locator("#assertions").fill(json.dumps([
                {"kind": "dom", "selector": "#ready"},
                {"kind": "json", "path": "/api/status", "json_pointer": "/ready", "equals": True},
            ]))
            if evidence:
                page.locator("#health-settings").screenshot(path=directory/"selection.png")
            rows = []
            for product in ("chromium", "firefox", "webkit"):
                page.select_option("#browser-engine", product)
                with page.expect_response(lambda r: r.url.endswith("/report"), timeout=45000) as response:
                    page.locator("#run-button").click()
                report = response.value.json()
                identity = report["checks"]["browser"]["identity"]
                assert identity["actual"] == product
                assert report["accessibility_summary"] == {"findings": 1, "truncated_views": 0, "views": 1}
                assert report["assertion_summary"]["PASS"] == (1 if product == "firefox" else 2)
                assert report["assertion_summary"]["NOT_TESTED"] == 0
                assert report["health_metrics"]["validation_coverage"]["validated"] == 1
                rows.append({key: report[key] for key in ("checks", "health_metrics", "accessibility_summary",
                                                          "assertion_summary", "assertion_results")})
                expect(page.locator("#results")).to_have_attribute("data-scan-id", report["scan_id"])
                prior = handler.receipts.copy()
                if product == "chromium":
                    page.locator("#comparison-add").click()
                    expect(page.locator("#comparison-message")).to_contain_text("One run selected")
                else:
                    with page.expect_response(lambda r: r.url.endswith("/api/browser-comparisons")) as result:
                        page.locator("#comparison-add").click()
                    comparison = result.value.json()
                    assert comparison["finding"] == "POSSIBLE_COMPATIBILITY", comparison
                    expect(page.locator("#comparison-data tbody tr")).to_have_count(len(rows))
                assert handler.receipts == prior
            if evidence:
                (directory/"reports.json").write_text(json.dumps(rows, indent=2))
                (directory/"comparison.json").write_text(json.dumps(comparison, indent=2))
                page.locator("#toast.show").wait_for(state="detached")
                panel = page.locator("#browser-comparison")
                panel.screenshot(path=directory/"comparison.png", animations="disabled")
                page.set_viewport_size({"width": 390, "height": 850})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                # Include the whole card below the sticky header in one capture.
                page.set_viewport_size({"width": 390, "height": 1450})
                panel.evaluate("e => e.scrollIntoView({block:'center', behavior:'instant'})")
                panel.screenshot(path=directory/"comparison-mobile.png", animations="disabled")
            page.locator("#comparison-clear").click()
            expect(page.locator("#comparison-data table")).to_have_count(0)
            assert not errors, errors
            browser.close()
        finally:
            server.should_exit = True
            thread.join(15)
            assert not thread.is_alive()
