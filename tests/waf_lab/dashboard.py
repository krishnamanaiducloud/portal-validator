"""Exercise the live dashboard and its JSON download against the WAF fixture."""
import json
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from verify import BASE


def exercise():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1366, "height": 920})
        errors = []
        page.on("pageerror", lambda error: errors.append(type(error).__name__))
        page.goto(BASE)
        page.locator("#target").fill("https://portal.test:8443/")
        page.locator("#private-network").check()
        page.locator("#pages").fill("5")
        page.locator("#start-urls").fill("/courses\n/reports")
        page.locator("#headers").uncheck()
        page.locator("#health-settings summary").click()
        page.locator("#probe-retries").fill("0")
        page.locator("#probe-interval").fill("200")
        page.locator("#browser-engine").select_option(os.getenv("BROWSER_ENGINE", "chromium"))
        for authorized in (False, True):
            page.locator("#monitoring-profile").fill("lab" if authorized else "")
            with page.expect_response(lambda r: r.url.endswith("/report") and r.status == 200, timeout=75000):
                page.locator("#run-button").click()
            panel = page.locator("#health-checks")
            expect(panel).to_be_visible()
            expected = ["REACHABLE", "HEALTHY", "ACCESSIBLE", "100%"] if authorized else [
                "REACHABLE", "UNKNOWN", "BLOCKED", "0%",
            ]
            expect(panel.locator(".health-metrics strong")).to_have_text(expected)
            if authorized:
                panel.locator("summary").click()
            expect(panel).to_contain_text("403")
            expect(panel).to_contain_text("200" if authorized else "FORBIDDEN")
            with page.expect_download() as download:
                page.locator("#download-button").click()
            report = json.loads(download.value.path().read_text(encoding="utf-8"))
            assert report["scan_configuration"]["min_request_interval_ms"] == 200
            assert report["scan_configuration"]["probe_retries"] == 0
            assert report["scan_configuration"]["monitoring_profile_configured"] is authorized
            assert report["health_metrics"]["validation_coverage"]["validated"] == (3 if authorized else 0)
            assert report["health_metrics"]["validation_coverage"]["known_in_scope"] == 3
            assert "PV_LAB_MONITOR_TOKEN" not in json.dumps(report)
            for width in (1366, 390):
                page.set_viewport_size({"width": width, "height": 920})
                assert panel.evaluate("(e) => e.scrollWidth <= e.clientWidth + 1")
                if directory := os.getenv("UI_EVIDENCE_DIR"):
                    expect(page.locator("#toast.show")).to_have_count(0, timeout=8000)
                    page.set_viewport_size({"width": width, "height": 1450})
                    panel.evaluate("e => e.scrollIntoView({block: 'center', behavior: 'instant'})")
                    panel.screenshot(path=Path(directory) / f"health-{'approved' if authorized else 'denied'}-{width}.png")
            page.set_viewport_size({"width": 1366, "height": 920})
        assert not errors, errors
        browser.close()
        print("Dashboard denied and approved flows, JSON downloads and desktop/mobile evidence passed")


if __name__ == "__main__":
    exercise()
