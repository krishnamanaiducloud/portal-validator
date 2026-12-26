"""Opt-in public observation only. Never supply a profile or credentials."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

from app.response_classification import classify_response


def observe(pw, channel, out):
    extension = Path(__file__).resolve().parents[1] / "companion"
    out.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        # Same private Playwright pipe as the installed-browser regression test.
        context = pw.chromium.launch_persistent_context(
            profile, channel=channel, headless=True, viewport={"width": 1280, "height": 820},
            args=["--enable-unsafe-extension-debugging"], ignore_default_args=["--disable-extensions"],
        )
        try:
            tab = context.pages[0]
            tab.goto("about:blank")
            session = context.browser.new_browser_cdp_session()
            ext = session.send("Extensions.loadUnpacked", {"path": str(extension)})["id"]
            [target] = session.send("Target.getTargets", {"filter": [{"type": "tab"}]})["targetInfos"]
            popup = context.new_page()
            popup.goto(f"chrome-extension://{ext}/popup.html")
            tab.bring_to_front()
            responses = Counter()
            tab.on("response", lambda response: responses.update([response.status]))
            response = tab.goto("https://udemy.com/", timeout=30000, wait_until="domcontentloaded")
            if urlsplit(tab.url).hostname not in {"udemy.com", "www.udemy.com"}:
                raise ValueError("Unexpected destination")
            status = response.status
            challenge = (response.header_value("cf-mitigated") or "").lower() == "challenge"
            classification = classify_response(status, {"cf-mitigated": "challenge"} if challenge else {})
            # Passive snapshot only. Never submit the challenge or retry a refusal.
            # A document can still be blank at DOMContentLoaded.
            tab.wait_for_timeout(1600)
            if urlsplit(tab.url).hostname not in {"udemy.com", "www.udemy.com"}:
                raise ValueError("Unexpected destination")
            tab.screenshot(path=out / "document.png", mask=[
                tab.locator("#cf-footer-item-ip, #cf-footer-ip-reveal, .ray-id, #challenge-footer, .footer .clearfix, #footer-text, #ray-id")
            ], timeout=10000)
            session.send("Extensions.triggerAction", {"id": ext, "targetId": target["targetId"]})
            popup.evaluate("""() => {
                document.querySelector('#site').checked = true;
                document.querySelector('button').click();
            }""")
            popup.locator("#evidence").wait_for(state="visible", timeout=8000)
            snapshot = json.loads(popup.locator("#report").text_content())
            popup.locator("body").screenshot(path=out / "companion.png")
            result = {
                "channel": channel, "version": context.browser.version,
                "observation_type": "automated_anonymous_disposable_profile",
                "user_opened": False, "credentials": False, "requested": "https://udemy.com/",
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "network": {"document_status": status, "cf_mitigated_challenge": challenge,
                            "classification": classification, "response_counts": dict(responses)},
                "companion": snapshot,
                "application_health": "UNKNOWN",
                "coverage": {"known": 1, "verified_application_pages": 0},
            }
            (out / "observation.json").write_text(json.dumps(result, indent=2) + "\n")
            print(json.dumps(result), flush=True)
        finally:
            context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--anonymous-only", action="store_true", required=True)
    parser.add_argument("--channel", choices=["chrome", "msedge"], required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with sync_playwright() as playwright:
        observe(playwright, args.channel, args.out / args.channel)
