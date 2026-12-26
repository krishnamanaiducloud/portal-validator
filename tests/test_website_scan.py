"""Exercise public website crawling and page verdicts with a real local browser."""

import json
from urllib.parse import urlsplit

import pytest

from app import main
from app.discovery import normalize_route_url
from app.main import execute_scan
from app.security import DestinationError
from test_public_access_scan import public_access_site, require_browser, scan_request


@pytest.fixture
def website(public_access_site, monkeypatch):
    origin, handler = public_access_site
    original_get = handler.do_GET
    responses = {
        "/catalog": (200, """
            <h1>Public training catalog</h1>
            <a href="/missing">Missing page</a>
            <a href="/denied">Restricted area</a>
            <a href="/challenge-403">Browser check</a>
            <a href="/challenge-503">Verification</a>
            <a href="/course?id=1">First course</a>
            <a href="/course?id=1&amp;utm_source=duplicate">First course again</a>
            <a href="/course?id=2&amp;token=fixture-private-link">Second course</a>
            <a href="/warning">Page with a script warning</a>"""),
        "/course": (200, """
            <h1>Public course information</h1>
            <a href="/lesson">Read the lesson</a>
            <a href="/catalog">Back to the catalog</a>"""),
        "/lesson": (200, """
            <h1>Introduction to the course</h1>
            <a href="/lesson/details">Full lesson details</a>"""),
        "/lesson/details": (200, "<h1>Full lesson details and references</h1>"),
        "/warning": (200, """
            <h1>Reading resources and links</h1>
            <script>console.error('An optional feature is unavailable')</script>"""),
        "/missing": (404, "<h1>The requested training page does not exist</h1>"),
        "/blank": (200, ""),
        "/soft-missing": (200, "<h1>Page not found</h1><p>Try another link in the catalog.</p>"),
        "/challenge-403": (403, "<h1>Browser verification required</h1>"),
        "/challenge-503": (503, "<h1>Browser verification required</h1>"),
        "/interactive": (200, '<div data-sitekey="fixture">Complete verification to continue</div>'),
    }

    def get(self):
        path = urlsplit(self.path).path
        if path not in responses:
            return original_get(self)
        handler.receipts[("GET", self.path)] += 1
        status, content = responses[path]
        if status >= 400 or path == "/interactive":
            content += '<a href="/must-not-crawl">Not application content</a>'
        body = f"<!doctype html><title>Training</title><main>{content}</main>".encode()
        self.send_response(status)
        if path in {"/challenge-403", "/challenge-503"}:
            self.send_header("Cf-Mitigated", "challenge")
            self.send_header("Set-Cookie", "check=fixture-private-cookie; HttpOnly")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    monkeypatch.setattr(handler, "do_GET", get)
    return origin, handler


@pytest.mark.asyncio
async def test_website_distinguishes_query_pages_and_continues_past_errors_and_challenges(website):
    await require_browser()
    origin, handler = website
    report = await execute_scan(scan_request(
        origin + "/catalog", max_depth=3, max_pages=20, check_performance=False,
    ))
    pages = {row["requested_url"].removeprefix(origin): row for row in report["route_inventory"]}
    passed = {"/catalog", "/course?id=1", "/course?id=2", "/lesson", "/lesson/details"}
    challenged = {"/challenge-403", "/challenge-503"}
    assert set(pages) == passed | challenged | {"/missing", "/denied", "/warning"}
    assert len(pages) == len(report["results"]) == len(report["route_inventory"])
    for path in passed:
        assert pages[path]["page_outcome"] == "PASSED"
        assert handler.receipts[("GET", path)] == 1
    assert pages["/missing"]["status"] == 404
    assert pages["/missing"]["page_outcome"] == "FAILED"
    assert pages["/missing"]["page_outcome_reason"] == "HTTP_ERROR"
    assert pages["/warning"]["page_outcome"] == "WARNING"
    assert pages["/denied"]["page_outcome"] == "BLOCKED"
    assert pages["/denied"]["page_outcome_reason"] == "AUTHORIZATION_DENIED"
    for path in challenged:
        assert pages[path]["page_outcome"] == "BLOCKED"
        assert pages[path]["page_outcome_reason"] == "CHALLENGE_REQUIRED"
        assert not any(item["blocking"] for item in pages[path]["finding_details"])
    assert report["summary"]["page_outcomes"] == {
        "PASSED": 5, "WARNING": 1, "FAILED": 1, "BLOCKED": 3, "UNVERIFIED": 0, "OUT_OF_SCOPE": 0,
    }
    assert not report["summary"]["coverage_complete"]
    assert handler.receipts[("GET", "/must-not-crawl")] == 0
    assert "fixture-private" not in json.dumps(report)


@pytest.mark.asyncio
@pytest.mark.parametrize("path,status,outcome,reason", [
    ("/interactive", 200, "BLOCKED", "CHALLENGE_REQUIRED"),
    ("/challenge-403", 403, "BLOCKED", "CHALLENGE_REQUIRED"),
    ("/missing", 404, "FAILED", "HTTP_ERROR"),
    ("/blank", 200, "FAILED", "PAGE_RENDER_ERROR"),
])
async def test_start_page_verdict_when_no_application_page_can_be_crawled(website, path, status, outcome, reason):
    await require_browser()
    origin, handler = website
    report = await execute_scan(scan_request(
        origin + path + "?token=fixture-private-start", readiness_timeout_ms=1500,
    ))
    assert report["scan_status"] == ("PARTIAL" if outcome == "BLOCKED" else "FAILED")
    assert report["start_page"]["status"] == status
    assert report["start_page"]["page_outcome"] == outcome
    assert report["start_page"]["page_outcome_reason"] == report["authentication_error"]["category"] == reason
    assert report["results"] == report["route_inventory"] == []
    assert report["coverage"]["discovery_status"] == "NOT_STARTED"
    counts = report["summary"]["page_outcomes"]
    assert counts[outcome] == sum(counts.values()) == 1
    assert handler.receipts[("GET", "/must-not-crawl")] == 0
    assert "fixture-private" not in json.dumps(report)


@pytest.mark.asyncio
async def test_visible_missing_page_is_a_failure_even_when_the_server_returns_200(website):
    await require_browser()
    origin, _ = website
    report = await execute_scan(scan_request(origin + "/soft-missing"))
    row, = report["results"]
    assert row["status"] == 200
    assert row["page_outcome"] == "FAILED"
    assert row["page_outcome_reason"] == "SOFT_404"


@pytest.mark.asyncio
async def test_unresolvable_site_has_a_page_verdict_without_starting_the_browser(monkeypatch):
    async def missing(*args):
        raise DestinationError("DNS_ERROR", "Destination hostname could not be resolved")

    monkeypatch.setattr(main, "resolve_and_validate", missing)
    report = await execute_scan(scan_request("missing.invalid"))
    assert report["start_page"]["page_outcome"] == "UNVERIFIED"
    assert report["health_metrics"]["validation_coverage"]["validated"] == 0
    assert report["checks"]["browser"]["outcome"] == "NOT_TESTED"
    assert report["start_page"]["page_outcome_reason"] == "DNS_ERROR"
    assert report["scan_timing"]["browser_contexts"] == 0


def test_query_identity_discards_signed_and_credential_parameters():
    url = "https://site.example/courses?x-api-key=secret&id=3&X-Amz-Signature=secret#/learn?sig=secret&id=7"
    assert normalize_route_url(url, query_policy="preserve") == "https://site.example/courses?id=3#/learn?id=7"
