"""Live UI integration, monitoring history and strictly local report imports."""
import json
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def check():
    directory = Path(os.environ["UI_EVIDENCE_DIR"])
    imports = Path(os.environ["JOURNEY_EVIDENCE"])
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": 1366, "height": 930})
        errors, requests = [], []
        page.on("pageerror", lambda exc: errors.append(type(exc).__name__))
        page.on("request", lambda request: requests.append(request.method))
        page.goto("http://127.0.0.1:18295/", wait_until="networkidle")
        page.locator("#synthetics summary").click()
        expect(page.locator("#synthetics")).to_contain_text("AVAILABILITY")
        expect(page.locator("#synthetics")).to_contain_text("COVERAGE")
        expect(page.locator("#synthetics")).to_contain_text("/monitor")
        page.locator("#synthetics button").click()
        expect(page.locator("#synthetics")).to_contain_text("Availability history")
        for width in (1366, 390):
            page.set_viewport_size({"width": width, "height": 1300})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            panel = page.locator("#synthetics")
            panel.evaluate("el=>el.scrollIntoView({block:'center',behavior:'instant'})")
            panel.screenshot(path=directory / f"monitors-{width}.png")
        page.locator("#real-user-browser summary").click()
        page.locator("#journey-browser").select_option("edge")
        expect(page.locator("#journey-command")).to_contain_text("--browser edge")
        view = page.locator("#journey-summary")
        start = len(requests)
        for scenario, outcome in (("dynamic", "PASS"), ("challenge", "RESTRICTED")):
            page.locator("#journey-file").set_input_files(imports / "edge" / (scenario + ".json"))
            expect(view).to_contain_text("edge · " + outcome)
        page.locator("#journey-file").set_input_files({
            "name": "bad.json", "mimeType": "application/json", "buffer": b'{"name":"<script>unsafe</script>"}',
        })
        expect(view).to_contain_text("Choose a valid")
        page.locator("#journey-clear").click()
        expect(view).to_be_empty()
        assert len(requests) == start
        page.set_viewport_size({"width": 1366, "height": 1000})
        page.goto("http://127.0.0.1:18293/")
        page.locator("#target").fill("https://portal.test:8443/")
        page.locator("#private-network").check()
        page.locator("#headers").uncheck()
        page.locator("#links").uncheck()
        page.locator("#health-settings summary").click()
        page.locator("#assertions").fill(json.dumps([
            {"kind": "http", "path": "/"},
            {"kind": "api", "path": "/api/summary"},
            {"kind": "json", "path": "/api/summary", "json_pointer": "/count", "equals": 7},
            {"kind": "dom", "selector": "#app-ready", "contains": "Dashboard"},
            {"kind": "response_time", "max_ms": 5000},
        ]))
        for name, expected in [("", "0 passed · 0 failed · 5 untested"), ("lab", "5 passed · 0 failed · 0 untested")]:
            page.locator("#monitoring-profile").fill(name)
            with page.expect_response(lambda r: r.url.endswith("/report") and r.status == 200, timeout=50000):
                page.locator("#run-button").click()
            panel = page.locator("#assertion-results")
            expect(panel).to_contain_text(expected)
            expect(page.locator("#toast.show")).to_have_count(0, timeout=8000)
            panel.evaluate("el=>el.scrollIntoView({block:'center',behavior:'instant'})")
            panel.screenshot(path=directory / f"assertions-{'approved' if name else 'denied'}.png")
            with page.expect_download() as event:
                page.locator("#download-button").click()
            report = json.loads(event.value.path().read_text())
            assert report["assertion_summary"]["PASS"] == (5 if name else 0)
            assert report["health_metrics"]["application_health"]["status"] == ("HEALTHY" if name else "UNKNOWN")
            (directory / f"assertions-{'approved' if name else 'denied'}.json").write_text(
                json.dumps(report["assertion_results"], indent=2))
        assert not errors, errors
        print("PASS live monitor history, incident types, mobile and desktop, local journey import, WAF assertions and JSON export")
        browser.close()


if __name__ == "__main__":
    check()
