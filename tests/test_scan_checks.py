"""Cross-layer regressions. No public service or actual credentials required."""
import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import checks, main, security
from app.checks import ScanChecks
from app.egress import BrowserEgress
from app.main import ScanRequest, execute_scan
from app.monitoring import load_monitoring_profile
from app.response_classification import classify_response
from test_public_access_scan import public_access_site, require_browser, scan_request


@pytest.mark.parametrize("status", [200, 301, 302, 401, 403, 404, 429, 500, 503])
def test_explicit_challenge_takes_precedence_without_cdn_false_positives(status):
    assert classify_response(status, {"CF-Mitigated": "  Challenge "}) == "CHALLENGE_REQUIRED"
    assert classify_response(status, {"cf-mitigated": "unrelated, challenge"}) == "CHALLENGE_REQUIRED"
    assert classify_response(status, {"server": "cloudflare", "cf-ray": "example"}) != "CHALLENGE_REQUIRED"
    assert classify_response(status, {}, '<form id="challenge-form"><script src="/cdn-cgi/challenge-platform/a">') == "CHALLENGE_REQUIRED"
    assert classify_response(status, {}, "Just a moment...") != "CHALLENGE_REQUIRED"


@pytest.mark.parametrize("markup", [
    "<form id='challenge-form'>",
    """<FORM method='POST' Id \r\n=\t "CHALLENGE-FORM" >""",
    "<form title='x > y' id  =  'challenge-form' action='/'>",
    "<script>window._cf_chl_opt = {};</script>",
])
def test_challenge_requires_paired_evidence(markup):
    assert classify_response(200, {}, markup) == "SUCCESS"
    script = "<script src='/CDN-CGI/Challenge-Platform/a'></script>"
    assert classify_response(200, {}, script + markup) == "CHALLENGE_REQUIRED"


@pytest.mark.parametrize("mention", [
    "challenge-form", "id='challenge-form'", "<div id='challenge-form'>",
    "<form data-id='challenge-form'>", "<form id='challenge-form-extra'>",
    '<form title="id=\'challenge-form\'">', "<!-- <form id='challenge-form'> -->",
    """<script>const example = "<form id='challenge-form'>";</script>""",
    "<form id='challenge-form", "x" * 65536 + "<form id='challenge-form'>",
])
def test_challenge_mentions_with_platform_path_remain_inconclusive(mention):
    document = "<script src='/cdn-cgi/challenge-platform/a'></script>" + mention
    assert classify_response(200, {}, document) == "SUCCESS"
    assert classify_response(403, {}, document) == "FORBIDDEN"


@pytest.mark.parametrize("field,value", [
    ("probe_retries", -1), ("probe_retries", 4), ("probe_timeout_ms", 249),
    ("probe_timeout_ms", 60001), ("min_request_interval_ms", -1),
    ("min_request_interval_ms", 60001), ("monitoring_profile", "../secret"),
])
def test_probe_bounds(field, value):
    with pytest.raises(ValidationError):
        ScanRequest(target="portal.test", **{field: value})


@pytest.fixture
def profiles(monkeypatch, tmp_path):
    config = tmp_path / "profiles.json"
    monkeypatch.setenv("MONITORING_PROFILES_FILE", str(config))
    monkeypatch.setenv("LAB_ONLY", "example-opaque-value")

    def write(**changes):
        config.write_text(json.dumps({"demo": {
            "origin": "https://portal.test", "health_path": "/health",
            "header_env": {"X-Monitor-Token": "LAB_ONLY"}, "readiness_selector": "#ready",
            **changes,
        }}))
    write()
    return write


def test_monitoring_requires_exact_https_origin_and_operator_secret(profiles):
    profile = load_monitoring_profile("demo", "https://PORTAL.test:443/app")
    assert profile.health_url == "https://portal.test/health"
    assert profile.headers == {"x-monitor-token": "example-opaque-value"}
    assert "example-opaque-value" not in repr(profile)
    assert profile.matches("https://portal.test/assets")
    for url in ["http://portal.test/", "https://www.portal.test/", "https://portal.test:8443/", "https://portal.test.evil/"]:
        assert not profile.matches(url)
        with pytest.raises(ValueError):
            load_monitoring_profile("demo", url)


@pytest.mark.parametrize("changes", [
    {"origin": "https://portal.test/path"}, {"origin": "http://portal.test"},
    {"health_path": "//external.test/"}, {"health_path": "/a/../secret"},
    {"health_path": "/health?token=private"}, {"status_url": "http://status.test/api/v2/status.json"},
    {"status_url": "https://status.test/other"}, {"header_env": {"Host": "LAB_ONLY"}},
    {"header_env": {"X-Forwarded-For": "LAB_ONLY"}}, {"header_env": {"Authorization": "MISSING_LAB_ONLY"}},
    {"headers": {"X-Key": "secret"}}, {"readiness_selector": ""},
])
def test_invalid_profiles_fail_closed_before_admission(profiles, changes):
    profiles(**changes)
    with TestClient(main.app) as client:
        response = client.post("/api/scans", json={"target": "portal.test", "monitoring_profile": "demo"})
        assert response.status_code == 400
        assert "LAB_ONLY" not in response.text and "opaque" not in response.text


def test_profile_never_combines_with_broader_credential_scope(profiles, monkeypatch):
    with TestClient(main.app) as client:
        for changes in [
            {"credential_hosts": ["www.portal.test"]},
            {"authentication": {"mode": "bearer", "token": "fixture-only"}},
        ]:
            response = client.post("/api/scans", json={"target": "portal.test", "monitoring_profile": "demo", **changes})
            assert response.status_code == 400
        monkeypatch.setenv("LAB_ONLY", "invalid\r\nHeader: secret")
        response = client.post("/api/scans", json={"target": "portal.test", "monitoring_profile": "demo"})
        assert response.status_code == 400
        assert "secret" not in response.text


@pytest.mark.parametrize("address", [
    "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:7f00:0001::",
    "100.100.100.200", "fd00:ec2::254", "fe80::1", "0.0.0.0", "::1",
])
def test_mixed_answers_and_transition_addresses_cannot_hide_blocked_ips(address):
    with pytest.raises(security.DestinationError):
        security.validate_resolved_addresses({"8.8.8.8", address}, allow_private=True)


@pytest.mark.asyncio
async def test_browser_egress_does_not_resolve_again_or_open_an_unapproved_tunnel(monkeypatch):
    calls = []

    async def resolve(host, private):
        calls.append(host)
        return ["192.0.2.1"] if len(calls) == 1 else ["127.0.0.1"]

    relay = BrowserEgress(resolve, False, 250)
    await relay.approve("https://portal.test/")
    await relay.approve("https://portal.test/other")
    assert calls == ["portal.test"]
    assert relay.destinations == {("portal.test", 443): ["192.0.2.1"]}
    async with relay.serve():
        port = int(relay.proxy["server"].split(":")[-1])
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"\x05\x01\x00")
        assert await reader.readexactly(2) == b"\x05\x00"
        writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x01\xbb")
        assert (await reader.readexactly(10))[1] == 2
        writer.close()
    assert calls == ["portal.test"]


def test_redaction_covers_challenge_credentials_and_reflections():
    message = "https://example.test/?__cf_chl_f_tk=fixture-value&cf_clearance=fixture-value&code=fixture-value"
    text = message + "\nCF-Access-Client-Secret: fixture-value\nX-Monitor-Token: fixture-value"
    assert "fixture-value" not in security.sanitize_text(text)
    with security.redact_scan_secrets(["opaque-example"]):
        assert "opaque-example" not in security.sanitize_text("DOM echo opaque-example")
        assert "opaque-example" not in str(security.redact_reflections({"title": ["opaque-example"]}))
    assert security.sanitize_text("opaque-example") == "opaque-example"


@pytest.mark.asyncio
async def test_completed_probes_survive_explicit_cancellation(monkeypatch):
    started = asyncio.Event()
    cancel = asyncio.Event()

    async def pending(*args, progress, **kwargs):
        progress["dns"] = {"outcome": "PASS"}
        started.set()
        await asyncio.sleep(60)

    monkeypatch.setattr(checks, "run_probes", pending)
    observation = ScanChecks(ScanRequest(target="portal.test"))
    async with asyncio.timeout(1):
        async with observation.running(time.perf_counter() + 60, cancel):
            await started.wait()
            cancel.set()
    assert observation.values["dns"]["outcome"] == "PASS"
    assert observation.values["http"]["outcome"] == "NOT_TESTED"


@pytest.mark.asyncio
async def test_browser_unavailable_is_not_a_failed_page_or_lost_health_check(monkeypatch, profiles):
    async def unavailable(*args, **kwargs):
        raise OSError("private-exception-text")

    async def resolve(*args):
        return ["192.0.2.1"]

    async def network(*args, **kwargs):
        await asyncio.sleep(0.1)
        return {**{name: {"outcome": "PASS"} for name in ("dns", "tcp", "tls", "http")},
                "service_status": {"outcome": "PASS", "indicator": "critical"}}

    async def endpoint(url, *, headers, **kwargs):
        assert url == "https://portal.test/health" and headers["x-monitor-token"] == "example-opaque-value"
        return {"outcome": "PASS", "status": 200}

    monkeypatch.setattr(main, "resolve_and_validate", resolve)
    monkeypatch.setattr(main, "launch_browser", unavailable)
    monkeypatch.setattr(checks, "run_probes", network)
    monkeypatch.setattr(checks, "check_health_endpoint", endpoint)
    report = await execute_scan(ScanRequest(target="portal.test", monitoring_profile="demo"))
    assert report["scan_status"] == "PARTIAL" and report["checks"]["browser"]["outcome"] == "ERROR"
    assert report["checks"]["application"]["outcome"] == "PASS"
    assert report["health_metrics"]["connectivity"]["status"] == "REACHABLE"
    assert report["health_metrics"]["validation_coverage"]["percent"] == 0
    assert report["summary"]["failed_pages"] == report["summary"]["healthy_routes"] == 0
    assert "private-exception-text" not in json.dumps(report) and "example-opaque-value" not in json.dumps(report)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 401, 403, 503])
async def test_header_alone_blocks_discovery_and_preserves_completed_network_checks(public_access_site, monkeypatch, status):
    await require_browser()
    origin, handler = public_access_site

    def challenged(self):
        handler.receipts[("GET", self.path)] += 1
        self.send_response(status)
        self.send_header("cF-mItIgAtEd", "Challenge")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b'<main>Welcome to the dashboard <a href="/bait">Reports</a></main>')

    monkeypatch.setattr(handler, "do_GET", challenged)
    async def observed(*args, **kwargs):
        await asyncio.sleep(0.4)
        return {"dns": {"outcome": "PASS"}, "tcp": {"outcome": "PASS"},
                "http": {"outcome": "PASS", "status": 200, "classification": "SUCCESS"},
                "service_status": {"outcome": "PASS", "indicator": "none"}}

    monkeypatch.setattr(checks, "run_probes", observed)
    report = await execute_scan(scan_request(
        origin, start_urls=["/reports", "/reports", "/help", "https://outside.invalid/"], readiness_selector="#missing",
    ))
    assert report["scan_status"] == "PARTIAL"
    assert report["checks"]["browser"]["classification"] == "CHALLENGE_REQUIRED"
    assert report["checks"]["http"]["classification"] == "SUCCESS"
    assert report["health_metrics"]["application_health"]["status"] == "UNKNOWN"
    assert report["health_metrics"]["validation_coverage"] == {
        "known_in_scope": 3, "validated": 0, "blocked": 1, "unverified": 2, "percent": 0, "total_site_coverage": "UNKNOWN",
    }
    assert report["results"] == [] and not handler.receipts[("GET", "/bait")]
    assert all(row["page_outcome"] == "UNVERIFIED" for row in report["unattempted_start_urls"])
