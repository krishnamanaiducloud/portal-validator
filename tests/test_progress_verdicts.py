"""Polling, summary and browser evidence must agree on denied or unready content."""
from collections import Counter
import time

from fastapi.testclient import TestClient
import pytest

from app import main
from app.reporting import aggregate_report, classify_page_result, navigation_coverage, page_progress
from app.scans import ScanRegistry
from test_public_access_scan import public_access_site, require_browser, scan_request


def observed(status=200, *, ready=True, classification=None, warning=False):
    result = classify_page_result(
        url="https://portal.example/", status=status, error=None, missing_security_headers=[],
        console_errors=["Optional component"] if warning else [], failed_resources=[],
        security_headers_tested=True, authentication_classification=classification,
    )
    return {**result, "status": status, "application_ready": ready}


def test_blocked_unready_and_late_denials_never_count_as_passed_or_failed():
    rows = [
        observed(403, classification="AUTHORIZATION_DENIED"),
        observed(429, classification="ACCESS_RESTRICTED"),
        observed(200, classification="CHALLENGE_REQUIRED"),
        observed(ready=False), observed(ready=False, warning=True),
        {**observed(), "authentication_status": "AUTHENTICATION_BLOCKED"},
    ]
    expected = dict(validated=0, healthy=0, warnings=0, failed=0)
    assert page_progress(rows) == expected
    summary = aggregate_report(rows)
    assert page_progress(rows) == expected
    for key in ("passed_pages", "passed", "pass", "healthy_routes", "failed_pages", "failed",
                "clean_pass_pages", "pass_with_warnings", "routes_with_warnings", "validation_failures",
                "warning_pages", "application_routes_validated"):
        assert summary[key] == 0, key
    assert not any(row["passed"] for row in rows)
    assert summary["page_outcomes"]["BLOCKED"] == 4
    assert summary["page_outcomes"]["UNVERIFIED"] == 2
    assert summary["access_issues"] == 3
    navigation = navigation_coverage(rows, summary)
    assert navigation["successful_views"] == navigation["failed_views"] == 0


def test_public_job_reconciles_late_readiness_results_and_legacy_warning_subset(monkeypatch):
    rows = [observed(), observed(warning=True), observed(404), observed(ready=False),
            observed(403, classification="AUTHORIZATION_DENIED")]
    summary = aggregate_report(rows)

    async def complete(req, *, scan_id, progress_callback, cancel_event):
        await progress_callback("VALIDATING_ROUTES", healthy=4, failed=1, validated=5)
        return {"results": rows, "route_inventory": rows, "summary": summary, "scan_id": scan_id}

    monkeypatch.setattr(main, "SCAN_REGISTRY", ScanRegistry())
    monkeypatch.setattr(main, "execute_scan", complete)
    with TestClient(main.app) as client:
        created = client.post("/api/scans", json={"target": "https://portal.example/"}).json()
        for _ in range(100):
            status = client.get(created["status_url"]).json()
            if status["report_ready"]:
                break
            time.sleep(0.01)
        assert status["report_ready"]
        assert status["healthy"] == status["warnings"] == status["failed"] == 1
        assert status["validated"] == 3 and status["discovered"] == 5
        summary = client.get(created["report_url"]).json()["summary"]
        assert summary["healthy_routes"] == summary["passed_pages"] == 2
        assert summary["routes_with_warnings"] == summary["failed_pages"] == 1
        assert summary["counter_invariants"]["warnings_are_subset_of_passed"]


@pytest.mark.parametrize("outcome,status,failed", [
    ("FAILED", 404, 1), ("FAILED", 500, 1), ("FAILED", 200, 1), ("FAILED", None, 0),
    ("BLOCKED", 200, 0), ("BLOCKED", 403, 0), ("UNVERIFIED", 200, 0),
])
@pytest.mark.asyncio
async def test_start_page_can_prove_an_error_without_claiming_a_blocked_view(monkeypatch, outcome, status, failed):
    async def complete(*args, **kwargs):
        return {"summary": {"page_outcomes": {outcome: 1}}, "results": [], "route_inventory": [],
                "start_page": {"page_outcome": outcome, "status": status}}

    monkeypatch.setattr(main, "execute_scan", complete)
    job = main.ScanJob("test")
    await main._run_scan_job(job, main.ScanRequest(target="portal.example"))
    assert job.healthy == job.warnings == 0
    assert job.failed == job.validated == failed


@pytest.mark.asyncio
async def test_chromium_live_progress_excludes_denied_routes(public_access_site):
    await require_browser()
    origin, _ = public_access_site
    snapshots = []

    async def observe(state, **values):
        if state == "VALIDATING_ROUTES" and "healthy" in values:
            snapshots.append(values)

    report = await main.execute_scan(scan_request(
        origin + "/help", start_urls=["/denied", "/rate-limited"], max_pages=3,
        check_service_status=False, probe_retries=0,
    ), progress_callback=observe)
    assert Counter(row["status"] for row in report["results"]) == {200: 1, 403: 1, 429: 1}
    assert snapshots and all(row["failed"] == 0 and row["healthy"] <= 1 for row in snapshots)
    assert snapshots[-1]["validated"] == snapshots[-1]["healthy"] == 1
    assert report["summary"]["page_outcomes"]["BLOCKED"] == 2
    assert report["summary"]["failed_pages"] == report["navigation_coverage"]["failed_views"] == 0
    assert report["health_metrics"]["validation_coverage"]["validated"] == 1
