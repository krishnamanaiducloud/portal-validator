"""No public network. Exercise the actual report endpoint with retained private jobs."""
import json
import time
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app import main
from app.accessibility import inspect_accessibility, summarize_accessibility
from app.browser_comparison import compare_reports, comparison_scope
from app.main import ScanRequest
from app.synthetics import Monitor
from test_dashboard_auth import client, credentials, isolated, login, secure, users


def observation(product, result, *, code=200, kind="dom", verified=1):
    ok = result in {"PASS", "WARNING"}
    restricted = result == "RESTRICTED"
    failed = result == "FAIL"
    return {
        "checks": {"browser": {"outcome": "PASS" if ok or failed else "BLOCKED" if restricted else "ERROR",
                               "identity": {"actual": product}, "status": code}},
        "scan_status": "COMPLETED", "target": "https://example.test/?secret=hidden",
        "results": [{"application_ready": ok or failed, "title": "hidden", "load_ms": 28,
                     "final_url": "https://example.test/hidden"}],
        "health_metrics": {
            "application_health": {"status": "HEALTHY" if ok else "UNHEALTHY" if failed else "UNKNOWN"},
            "content_accessibility": {"status": "ACCESSIBLE" if ok or failed else "BLOCKED" if restricted else "UNKNOWN"},
            "validation_coverage": {"validated": verified if ok or failed else 0, "known_in_scope": 1,
                                    "blocked": int(restricted)},
        },
        "assertion_results": [{"kind": kind, "outcome": "FAIL" if failed else "PASS", "endpoint": "hidden"}],
    }


@pytest.mark.parametrize("data", [
    {"browser_product": "custom"}, {"browser_product": "firefox", "browser_engine": "chromium"},
    {"browser_product": "chrome", "browser_engine": "webkit"}, {"browser_product": "safari"},
    {"browser_product": "../malicious"}, {"browser_product": ["webkit"]}, {"executable_path": "/bin/x"},
    {"headless": False}, {"browser_product": "firefox-system"},
])
def test_browser_policy_closed(data):
    with pytest.raises(ValidationError):
        ScanRequest(target="example.test", **data)


def test_browser_inference_and_monitor_history_isolation():
    assert ScanRequest(target="example.test", browser_product="firefox").browser_engine == "firefox"
    assert ScanRequest(target="example.test", browser_product="auto", browser_engine="webkit").browser_engine == "webkit"
    base = Monitor(name="foo", target="https://example.test/")
    other = Monitor(name="foo", target=base.target, browser_product="webkit")
    assert base.series != other.series and other.request(ScanRequest).browser_engine == "webkit"
    assert not other.request(ScanRequest).browser_fallback


def test_scope_uses_private_values_instead_of_display_redactions():
    opts = {"target": "https://example.test/?private=x",
            "assertions": [{"kind": "dom", "selector": "#one"}],
            "authentication": {"mode": "bearer", "token": "original"}}
    key = comparison_scope(ScanRequest(**opts))
    assert comparison_scope(ScanRequest(**opts, browser_product="firefox", browser_fallback=True)) == key
    for changes in [{"authentication": {"mode": "bearer", "token": "changed"}},
                    {"target": "https://example.test/?private=y"},
                    {"assertions": [{"kind": "dom", "selector": "#two"}]}, {"max_pages": 2}]:
        assert comparison_scope(ScanRequest(**{**opts, **changes})) != key


@pytest.mark.parametrize("left,right,expected", [
    (observation("chrome", "PASS"), observation("firefox", "FAIL"), "POSSIBLE_COMPATIBILITY"),
    (observation("chrome", "PASS"), observation("firefox", "FAIL", kind="response_time"), "FAILURES_REQUIRE_REVIEW"),
    (observation("chrome", "PASS"), observation("firefox", "FAIL", code=503), "RESPONSE_VARIATION"),
    (observation("chrome", "FAIL"), observation("firefox", "FAIL"), "SHARED_FAILURE"),
    (observation("chrome", "PASS"), observation("firefox", "PASS"), "NO_FAILURE_OBSERVED"),
    (observation("chrome", "PASS"), observation("chrome", "FAIL"), "INSUFFICIENT_EVIDENCE"),
    (observation("chrome", "PASS"), observation("firefox", "RESTRICTED"), "ACCESS_RESTRICTION"),
    (observation("chrome", "PASS"), observation("firefox", "PASS", verified=0), "INSUFFICIENT_EVIDENCE"),
    (observation("chrome", "PASS"), observation("firefox", "UNTESTED"), "INSUFFICIENT_EVIDENCE"),
    (observation("chrome", "PASS"), observation("firefox", "PASS", code=429), "ACCESS_RESTRICTION"),
    (observation("chrome", "PASS"), {}, "INSUFFICIENT_EVIDENCE"),
])
def test_conservative_findings(left, right, expected):
    result = compare_reports([left, right])
    assert result["finding"] == expected
    assert "hidden" not in json.dumps(result)


def test_redirect_variants_missing_scope_and_other_failures():
    a, b = observation("chromium", "PASS"), observation("firefox", "FAIL")
    b["results"][0]["final_url"] = "https://example.test/#/other"
    assert compare_reports([a, b])["finding"] == "RESPONSE_VARIATION"
    a["results"][0]["final_url"] = "https://example.test/?token=%5BREDACTED%5D"
    assert compare_reports([a, b])["finding"] == "INSUFFICIENT_EVIDENCE"
    b["checks"]["health_endpoint"] = {"outcome": "FAIL"}
    assert compare_reports([a, b])["finding"] == "HEALTH_ENDPOINT_FAILURE"
    c, d = observation("chrome", "PASS"), observation("firefox", "FAIL")
    d["assertion_results"].append({"kind": "json", "outcome": "FAIL"})
    assert compare_reports([c, d])["finding"] == "FAILURES_REQUIRE_REVIEW"


def test_admin_cannot_mix_owners_and_other_operators_cannot_read(client, credentials):
    jobs = [main.SCAN_REGISTRY.create(str(uuid4())) for _ in range(2)]
    for job, name in zip(jobs, ("chrome", "firefox")):
        job.report = observation(name, "PASS")
        job.owner, job.comparison_scope = "alice", b"opaque"
        job.update("COMPLETED")
        assert "comparison_scope" not in job.snapshot()

    def post(user="alice", ids=None):
        return client.post("/api/browser-comparisons", auth=login(credentials, user),
                           json={"scan_ids": ids or [j.scan_id for j in jobs]})

    assert post("reader").status_code == 403
    assert post("bob").status_code == 404
    assert post(ids=[jobs[0].scan_id]*2).status_code == 422
    assert post(ids=[str(uuid4()) for _ in range(9)]).status_code == 422
    assert post().json()["distinct_tested_browsers"] == 2
    assert "opaque" not in post().text
    jobs[0].owner = "bob"
    assert post("manager").status_code == 409
    jobs[0].owner = "alice"
    jobs[0].comparison_scope = b"different"
    assert post().status_code == 409
    jobs[0].report = None
    assert post().status_code == 409


def test_inventory_is_scoped_and_redacted(client, credentials):
    assert client.get("/api/browsers").status_code == 401
    data = client.get("/api/browsers", auth=login(credentials)).json()
    assert data["scope"] == "SCANNER_HOST"
    assert {b["id"] for b in data["browsers"]} >= {"chromium", "firefox", "webkit", "chrome", "brave", "msedge"}
    assert all("path" not in b for b in data["browsers"])
    assert not any(b["available"] for b in data["browsers"] if b["mode"] == "companion_only")
    assert client.get("/api/browsers", auth=login(credentials)).json() == data


@pytest.mark.asyncio
async def test_advisory_dom_check_bounds_and_untrusted_values():
    class Page:
        async def evaluate(self, _):
            return {"unnamed_links": "page secret"}

    page = Page()
    assert await inspect_accessibility(page, time.perf_counter() + 1) is None
    assert await inspect_accessibility(page, time.perf_counter()) is None
    assert summarize_accessibility([{"page_outcome": "BLOCKED", "accessibility": {"findings": 1}}])["findings"] is None
