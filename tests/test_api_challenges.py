"""A WAF interstitial proves HTTP reachability, never application API behavior."""

import json

import pytest

from app.health import api_health_findings
from app.main import execute_scan
from app.network import summarize_route_api_coverage, target_api_failure
from app.reporting import (
    aggregate_api_events, aggregate_report, build_coverage_dimensions, classify_page_result,
    refresh_route_api_health, request_failure_types,
)
from app.response_classification import classify_response
from test_public_access_scan import public_access_site, require_browser, scan_request


def api_event(status, *, challenge, **overrides):
    headers = {"CF-Mitigated": "challenge"} if challenge else {}
    return {
        "url": "https://portal.test/api/read", "status": status, "method": "GET",
        "http_classification": classify_response(status, headers), "traffic_role": "APPLICATION_API",
        "importance": "REQUIRED", "response_seen": True, "response_completed": True,
        "request_dispatched": True, "lifecycle_status": "COMPLETED", **overrides,
    }


@pytest.mark.parametrize("status", [200, 401, 403, 429, 503])
def test_interstitial_is_neither_success_nor_target_failure(status):
    event = api_event(status, challenge=True)
    assert not target_api_failure(event)
    assert request_failure_types(event) == []
    assert summarize_route_api_coverage([event])["application_apis_executed"] == 0
    item = aggregate_api_events([event])[0]
    assert item["response_status_counts"] == item["challenge_status_counts"] == {str(status): 1}
    assert item["completed_calls"] == item["challenged_calls"] == 1
    assert item["target_failure_count"] == item["business_success_calls"] == 0
    assert item["failure_classifications"] == item["failure_type_counts"] == {}
    assert item["validation_status"] == "BLOCKED" and item["health"] == "NOT_TESTED"
    assert item["validation_reasons"][0]["code"] == "CHALLENGE_REQUIRED"
    findings = api_health_findings([event])
    assert [finding["type"] for finding in findings] == ["API_CHALLENGE_REQUIRED"]
    assert not findings[0]["target_failure"] and not findings[0]["blocking"]

    route = classify_page_result(
        url="https://portal.test/", status=200, error=None,
        missing_security_headers=[], console_errors=[], failed_resources=[], security_headers_tested=True,
    )
    route = refresh_route_api_health(route, [event])
    assert route["classification"] == "PASS_WITH_WARNINGS" and route["api_status"] == "WARNING"
    assert route["warning_codes"] == ["API_CHALLENGE_REQUIRED"]
    assert route["api_failures"] == route["failed_required_api_count"] == 0
    summary = aggregate_report([route], api_events=[event])
    assert summary["api_requests_challenged"] == summary["api_responses_completed"] == 1
    assert summary["api_requests_failed"] == summary["api_http_failures"] == summary["failed_pages"] == 0
    assert summary["coverage_grade"] == "PARTIAL"
    assert build_coverage_dimensions([route], summary)["api"]["status"] == "PARTIAL"


def test_mixed_responses_distinguish_actual_failures_and_partial_coverage():
    events = [api_event(503, challenge=True), api_event(200, challenge=False)]
    item = aggregate_api_events(events)[0]
    assert item["target_failure_count"] == 0 and item["business_success_calls"] == 1
    assert item["validation_outcome"] == "PARTIAL" and item["health"] == "INCOMPLETE"
    assert summarize_route_api_coverage(events)["application_apis_executed"] == 1

    events.append(api_event(503, challenge=False))
    item = aggregate_api_events(events)[0]
    assert item["health"] == item["validation_status"] == "FAILED"
    assert item["status_5xx"] == 2 and item["target_failure_count"] == 1
    assert item["failure_type_counts"] == {"HTTP_5XX": 1}
    assert item["challenge_status_counts"] == {"503": 1}
    assert sum(finding["blocking"] for finding in api_health_findings(events)) == 1


def test_http_challenge_before_a_failed_body_does_not_become_application_failure():
    event = api_event(503, challenge=True, response_completed=False, request_failed=True,
                      lifecycle_status="FAILED", error="net::ERR_CONNECTION_RESET")
    item = aggregate_api_events([event])[0]
    assert item["lifecycle_status_counts"] == {"FAILED": 1}
    assert item["failed_calls"] == item["target_failure_count"] == item["response_body_failures"] == 0
    assert item["health"] == "NOT_TESTED"
    summary = aggregate_report([], api_events=[event])
    assert summary["api_requests_failed"] == 0 and summary["api_requests_challenged"] == 1


@pytest.mark.asyncio
async def test_real_challenged_fetch_does_not_expire_session_or_stop_discovery(monkeypatch, public_access_site):
    await require_browser()
    origin, handler = public_access_site
    original = handler.do_GET

    def respond(self):
        if self.path == "/initial":
            body = b"""<main><h1>Portal application dashboard</h1>
                <a href="/other">Another section</a></main>
                <script>for (const status of [200,401,503]) fetch('/api/read-' + status)</script>"""
            self.send_response(200)
        elif self.path.startswith("/api/read-"):
            body = b"<h1>Do not report this interstitial body</h1>"
            self.send_response(int(self.path[-3:]))
            self.send_header("cf-mitigated", "challenge")
        else:
            return original(self)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    monkeypatch.setattr(handler, "do_GET", respond)
    report = await execute_scan(scan_request(
        origin + "/initial", authentication={"mode": "bearer", "token": "fixture-only"},
        check_console=False, min_request_interval_ms=0,
    ))
    assert {item["requested_url"] for item in report["results"]} == {origin + "/initial", origin + "/other"}
    summary = report["summary"]
    assert summary["failed_pages"] == summary["api_failures"] == summary["api_requests_failed"] == 0
    assert summary["api_requests_challenged"] == 3
    assert all(item["health"] == "NOT_TESTED" for item in report["api_inventory"])
    assert "Do not report this interstitial body" not in json.dumps(report)
