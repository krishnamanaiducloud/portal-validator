"""Offline browser regression for the original Udemy challenge records.

This exercises the current dashboard's unsigned file importer. It cannot
validate the original website or establish a live browser extension session.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import mimetypes
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

STATIC = Path(__file__).resolve().parents[1] / "app/static"
ORIGIN = "http://127.0.0.1:39877"


def evidence(path):
    if path.stat().st_size > 4096:
        raise ValueError("Expected the original small test record")
    raw = path.read_bytes()
    original = json.loads(raw)
    snapshot = original["companion"]
    if (original["user_opened"] or not original["network"]["cf_mitigated_challenge"]
            or original["network"]["document_status"] != 403 or snapshot["hostname"] != "udemy.com"
            or snapshot["outcome"] != "CHALLENGE_REQUIRED" or snapshot["document_http_status"] != 403):
        raise ValueError("Not a historical anonymous challenge observation")
    return snapshot, hashlib.sha256(raw).hexdigest()


def launch(pw, browser):
    if browser in {"chrome", "msedge"}:
        return pw.chromium.launch(channel=browser)
    if browser == "brave":
        path = Path(os.environ["LOCALAPPDATA"]) / "BraveSoftware/Brave-Browser/Application/brave.exe"
        return pw.chromium.launch(executable_path=path)
    return getattr(pw, browser).launch()


def replay(pw, name, source, out):
    if not __debug__:
        raise RuntimeError("Run without -O")
    target = out / name
    target.mkdir(parents=True, exist_ok=False)
    browser = launch(pw, name)
    try:
        context = browser.new_context(viewport={"width": 1400, "height": 950},
                                      service_workers="block")
        errors, calls, external = [], [], []
        checked = []

        def respond(route):
            request = route.request
            calls.append(1)
            url = urlsplit(request.url)
            if request.method != "GET" or url.scheme + "://" + url.netloc != ORIGIN:
                external.append(1)
                route.abort()
                return
            path = url.path
            if path.startswith("/api/"):
                route.fulfill(json={})
                return
            asset = STATIC / ("index.html" if path == "/" else Path(path).name)
            if asset.is_file() and path in {"/", "/static/" + asset.name}:
                route.fulfill(path=asset, content_type=(
                    "application/javascript" if asset.suffix == ".js"
                    else mimetypes.guess_type(asset.name)[0]))
            else:
                route.abort()

        context.route("**/*", respond)
        page = context.new_page()
        page.on("pageerror", lambda _: errors.append(1))
        page.goto(ORIGIN + "/", wait_until="networkidle")
        page.locator("#companion-import summary").click()
        def scan_dom():
            # Playwright hides carets during screenshots and can leave empty
            # style attributes on otherwise unchanged search fields.
            return page.locator("#results").inner_html().replace(' style=""', "")

        before = scan_dom()
        calls.clear()
        for origin in ["chrome", "msedge"]:
            snapshot, digest = evidence(source / origin / "observation.json")
            field = page.locator("#companion-file")
            field.set_input_files({"name": "portal-observation.json", "mimeType": "application/json",
                                   "buffer": json.dumps(snapshot).encode()})
            output = page.locator("#companion-observation")
            m = snapshot["metrics"]
            for marker in ("Possible browser challenge", "Document HTTP 403", "Reported host udemy.com",
                           f"{m['visible_links']}/{m['links']} visible web links",
                           f"{m['resources']['total']} resource entries",
                           f"First byte {m['ttfb_ms']} ms", f"DOM ready {m['dom_ms']} ms",
                           "application health remain unverified"):
                expect(output).to_contain_text(marker)
            assert scan_dom() == before
            assert page.evaluate("lastReport === null")
            page.locator("#companion-import").screenshot(path=target / f"from-{origin}.png",
                                                        caret="initial")
            page.locator("#companion-clear").click()
            expect(output).to_be_empty()
            assert scan_dom() == before
            checked.append({"source": origin, "source_sha256": digest,
                            "observed_at": snapshot["observed_at"], "result": "CHALLENGE_REQUIRED",
                            "dashboard_display": "PASS", "application_health": "UNKNOWN"})
        assert not errors and not calls and not external, (len(errors), len(calls), len(external))
        result = {"mode": "offline_dashboard_file_import", "tested_at": datetime.now(timezone.utc).isoformat(),
                  "viewer": name, "playwright_reported_browser_version": browser.version, "records": checked,
                  "import_requests": len(calls), "page_external_requests": len(external),
                  "javascript_errors": len(errors), "server_results_unchanged": True,
                  "new_udemy_pages_visited": 0, "application_pages_validated": 0,
                  "importer_sha256": hashlib.sha256((STATIC / "companion-import.js").read_bytes()).hexdigest()}
        (target / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(name, browser.version, "two historical imports passed", flush=True)
    finally:
        browser.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--browser", choices=["chromium", "firefox", "webkit", "chrome", "msedge", "brave"],
                   action="append", required=True)
    args = p.parse_args()
    with sync_playwright() as playwright:
        for requested in args.browser:
            replay(playwright, requested, args.source, args.out)
