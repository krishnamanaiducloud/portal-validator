"""Browser assertions are passive, bounded and limited to accessible evidence."""

import asyncio
import json
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from playwright.async_api import async_playwright
from pydantic import TypeAdapter, ValidationError

from app.assertions import AssertionList, AssertionObserver, MAX_JSON_BYTES
from app.browser_engines import BROWSER_ENGINES
from app.main import app, execute_scan
from test_public_access_scan import public_access_site, scan_request


RULES = TypeAdapter(AssertionList)
ORIGIN = "https://portal.test"


def checks(*values):
    return AssertionObserver(RULES.validate_python(list(values)), ORIGIN)


@pytest.mark.parametrize("invalid", [
    {"kind": "execute", "script": "alert(1)"}, {"kind": "api", "method": "DELETE"},
    {"kind": "http", "expected_status": True}, {"kind": "http", "expected_status": "200"},
    {"kind": "http", "path": "//other.test/"}, {"kind": "http", "path": "/../api"},
    {"kind": "http", "path": "/api?token=secret"}, {"kind": "http", "path": "/#fragment"},
    {"kind": "api", "path": "https://other.test/"}, {"kind": "api", "path": "/%2e%2e/action"},
    {"kind": "json", "json_pointer": "/data/~bad"}, {"kind": "json", "json_pointer": "/auth/password"},
    {"kind": "json", "json_pointer": "/result", "equals": {"too": "complex"}},
    {"kind": "json", "json_pointer": "/result", "equals": "x" * 513},
    {"kind": "dom", "selector": "button >> text=Save"}, {"kind": "dom", "selector": "xpath=//input"},
    {"kind": "dom", "selector": "input[value=secret]"},
    {"kind": "dom", "selector": "main", "max_ms": 5000}, {"kind": "dom", "selector": " "},
    {"kind": "response_time"}, {"kind": "response_time", "max_ms": -1},
    {"kind": "response_time", "method": "POST", "max_ms": 1},
])
def test_reject_unsafe_ambiguous_or_unbounded_configuration(invalid):
    with pytest.raises(ValidationError):
        RULES.validate_python([invalid])


def test_assertion_count_bounded_and_configuration_errors_are_redacted():
    with pytest.raises(ValidationError):
        RULES.validate_python([{"kind": "http"}] * 51)
    with TestClient(app) as client:
        response = client.post("/api/scans", json={
            "target": ORIGIN, "assertions": [{"kind": "http", "headers": {"Authorization": "fixture-secret"}}],
        })
    assert response.status_code == 422
    assert "fixture-secret" not in response.text


class Context:
    def on(self, name, callback):
        if name == "request":
            self.start = callback
            return
        assert name == "response"
        self.callback = callback

    def remove_listener(self, name, callback):
        if name == "request":
            assert self.start == callback
            self.start = None
            return
        assert name == "response" and self.callback == callback
        self.callback = None


class Response:
    url = ORIGIN + "/api/read?token=fixture-private"
    status = 200

    def __init__(self, page, *, body=b'{"ok":true}', headers=None, elapsed=50):
        self.request = SimpleNamespace(resource_type="fetch", frame=SimpleNamespace(parent_frame=None, page=page),
                                       method="GET", timing={"responseEnd": elapsed}, sizes=self.sizes)
        self.content = body
        self.headers = headers if headers is not None else {"content-type": "application/json"}
        self.reads = 0

    async def finished(self):
        pass

    async def sizes(self):
        return {"responseBodySize": len(self.content)}

    async def body(self):
        self.reads += 1
        return self.content


@pytest.mark.asyncio
async def test_one_response_body_per_matching_group_and_no_values_in_results():
    monitor = checks(
        {"kind": "json", "path": "/api/read", "json_pointer": "/a~1b/0/a~0b", "equals": "private-value"},
        {"kind": "json", "path": "/api/read", "json_pointer": "/present", "equals": None},
        {"kind": "json", "path": "/api/read", "json_pointer": "/boolean", "equals": 1},
        {"kind": "json", "path": "/api/read", "json_pointer": "/missing"},
        {"kind": "json", "path": "/api/read", "json_pointer": "/present"},
        {"kind": "response_time", "source": "api", "path": "/api/read", "max_ms": 25},
    )
    context, page = Context(), SimpleNamespace(url=ORIGIN + "/")
    monitor.attach(context)
    response = Response(page, body=b'{"a/b":[{"a~b":"private-value"}],"present":null,"boolean":true}')
    context.callback(response)
    await monitor.evaluate_dom(page, ready=True, deadline=time.perf_counter() + 2)
    await monitor.finish(deadline=time.perf_counter() + 2)
    rows = monitor.results()
    assert response.reads == 1 and context.callback is None
    assert [item["outcome"] for item in rows] == ["PASS", "PASS", "FAIL", "FAIL", "PASS", "FAIL"]
    assert [item["reason"] for item in rows[2:4]] == ["JSON_VALUE_MISMATCH", "JSON_PATH_MISSING"]
    assert rows[-1]["response_ms"] == 50 and rows[-1]["reason"] == "RESPONSE_TOO_SLOW"
    assert all(item["outcome"] == "NOT_TESTED" for item in monitor.results(accessible=False))
    for token in ("fixture-private", "private-value", "boolean", "a~1b"):
        assert token not in json.dumps(rows) and token not in repr(monitor.rules)


@pytest.mark.asyncio
@pytest.mark.parametrize("headers,payload", [
    ({"content-type": "text/html"}, b"<p>sign in</p>"),
    ({"content-type": "application/json", "content-encoding": "gzip"}, b"compressed"),
    ({"content-type": "application/json", "content-length": "999999999"}, b"not-read"),
    ({"content-type": "application/json"}, b"x" * (MAX_JSON_BYTES + 1)),
    ({"content-type": "application/json", "cf-mitigated": "challenge"}, b'{"ok":true}'),
])
async def test_unknown_oversize_or_challenged_body_is_never_read(headers, payload):
    context, page = Context(), SimpleNamespace(url=ORIGIN + "/")
    monitor = checks({"kind": "json", "path": "/api/read", "json_pointer": "/ok"})
    monitor.attach(context)
    response = Response(page, body=payload, headers=headers)
    context.callback(response)
    await monitor.evaluate_dom(page, ready=True, deadline=time.perf_counter() + 1)
    await monitor.finish(deadline=time.perf_counter() + 1)
    assert monitor.results()[0]["outcome"] == "NOT_TESTED" and response.reads == 0


@pytest.mark.asyncio
async def test_deadline_cancels_response_work_and_does_not_claim_success():
    context, page = Context(), SimpleNamespace(url=ORIGIN + "/")
    monitor = checks({"kind": "json", "path": "/api/read", "json_pointer": "/ok"})
    monitor.attach(context)
    response = Response(page)
    response.finished = lambda: asyncio.sleep(60)
    context.callback(response)
    start = time.perf_counter()
    await monitor.evaluate_dom(page, ready=True, deadline=start + 0.1)
    await monitor.finish(deadline=start + 0.1)
    assert time.perf_counter() - start < 1
    assert monitor.results()[0]["outcome"] == "NOT_TESTED"
    assert response.reads == 0 and not monitor._pending


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b"invalid", b'{"ok":false,"ok":true}', b'{"ok":NaN}'])
async def test_ambiguous_or_invalid_json_cannot_match(body):
    context, page = Context(), SimpleNamespace(url=ORIGIN + "/")
    monitor = checks({"kind": "json", "path": "/api/read", "json_pointer": "/ok"})
    monitor.attach(context)
    context.callback(Response(page, body=body))
    await monitor.evaluate_dom(page, ready=True, deadline=time.perf_counter() + 1)
    await monitor.finish(deadline=time.perf_counter() + 1)
    assert monitor.results()[0]["reason"] == "INVALID_JSON"


@pytest.mark.asyncio
async def test_aborted_200_transfer_and_excessive_matches_cannot_pass():
    context, page = Context(), SimpleNamespace(url=ORIGIN + "/")
    monitor = checks({"kind": "api", "path": "/api/read"})
    monitor.attach(context)
    failed = Response(page)
    failed.request.failure = "net::ERR_ABORTED"
    context.callback(failed)
    await monitor.evaluate_dom(page, ready=True, deadline=time.perf_counter() + 1)
    await monitor.finish(deadline=time.perf_counter() + 1)
    assert monitor.results()[0]["reason"] == "RESPONSE_INCOMPLETE"

    monitor = checks({"kind": "api", "path": "/api/read"})
    monitor.attach(context)
    for _ in range(500):
        context.callback(Response(page))
    await monitor.evaluate_dom(page, ready=True, deadline=time.perf_counter() + 1)
    await monitor.finish(deadline=time.perf_counter() + 1)
    row, = monitor.results()
    assert row["reason"] == "OBSERVATION_LIMIT" and row["observations"] <= 16


@pytest.mark.asyncio
async def test_wrong_origin_wrong_method_and_unready_document_do_not_pass():
    context, page = Context(), SimpleNamespace(url=ORIGIN + "/")
    monitor = checks({"kind": "api", "path": "/api/read"})
    monitor.attach(context)
    other = Response(page)
    other.url = "https://other.test/api/read"
    context.callback(other)
    other.url = ORIGIN + "/api/read"
    other.request.method = "POST"
    context.callback(other)
    assert monitor.results()[0]["reason"] == "NOT_OBSERVED"
    context.callback(Response(page))
    await monitor.evaluate_dom(page, ready=False, deadline=time.perf_counter() + 1)
    await monitor.finish(deadline=time.perf_counter() + 1)
    result, = monitor.results()
    assert result["observations"] == 1 and result["outcome"] == "NOT_TESTED"


@pytest.mark.asyncio
async def test_one_genuine_mismatch_is_not_masked_by_a_later_success():
    context, page = Context(), SimpleNamespace(url=ORIGIN + "/")
    monitor = checks({"kind": "api", "path": "/api/read"})
    monitor.attach(context)
    for status in (503, 401, 200):
        response = Response(page)
        response.status = status
        context.callback(response)
    await monitor.evaluate_dom(page, ready=True, deadline=time.perf_counter() + 1)
    await monitor.finish(deadline=time.perf_counter() + 1)
    row, = monitor.results()
    assert row["outcome"] == "FAIL" and row["status"] == 503 and row["observations"] == 3


@pytest.fixture
def dashboard(monkeypatch, public_access_site):
    origin, handler = public_access_site

    def respond(self):
        path = urlsplit(self.path).path
        handler.receipts[("GET", path)] += 1
        body = b"""<!doctype html><title>Live data</title><main>
        <h1>Read-only application status</h1><span id="result">Waiting</span></main>
        <script>fetch('/api/read?token=fixture-private').then(r=>r.json()).then(data=>{
           document.querySelector('#result').textContent = 'Ready';
           document.querySelector('#result').dataset.ready = 'yes';
        })</script>"""
        if path == "/api/read":
            body = b'{"ready":true,"message":"not-public-response"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if path == "/api/read" else "text/html")
        if path == "/challenge":
            self.send_header("Cf-Mitigated", "challenge")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    monkeypatch.setattr(handler, "do_GET", respond)
    return origin, handler


@pytest.mark.asyncio
@pytest.mark.parametrize("engine", BROWSER_ENGINES)
async def test_real_browser_verifies_dynamic_content_without_replaying_api(dashboard, engine):
    async with async_playwright() as playwright:
        if not Path(getattr(playwright, engine).executable_path).is_file():
            pytest.skip(f"Playwright {engine} is not installed")
    origin, handler = dashboard
    report = await execute_scan(scan_request(
        origin, browser_engine=engine, readiness_selector="[data-ready=yes]", max_pages=1, check_links=False,
        assertions=[
            {"kind": "http", "expected_status": 200},
            {"kind": "api", "path": "/api/read", "expected_status": 200},
            {"kind": "json", "path": "/api/read", "json_pointer": "/ready", "equals": True},
            {"kind": "dom", "selector": "main > #result", "contains": "Ready"},
            {"kind": "response_time", "path": "/api/read", "source": "api", "max_ms": 10000},
            {"kind": "response_time", "max_ms": 10000},
            {"kind": "dom", "selector": ".not-present"},
            {"kind": "api", "path": "/never-requested"},
        ],
    ))
    rows = report["assertion_results"]
    assert [row["outcome"] for row in rows] == ["PASS"] * 6 + ["FAIL", "NOT_TESTED"], rows
    assert report["assertion_summary"] == {"PASS": 6, "FAIL": 1, "NOT_TESTED": 1}
    assert report["health_metrics"]["application_health"]["status"] == "UNHEALTHY"
    assert handler.receipts[("GET", "/api/read")] == 1
    assert handler.receipts[("GET", "/never-requested")] == 0
    assert all(value not in json.dumps(report) for value in ("fixture-private", "not-public-response", ".not-present"))


@pytest.mark.asyncio
async def test_real_challenge_with_an_incidental_success_cannot_validate_content(dashboard):
    async with async_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("Playwright Chromium is not installed")
    origin, _ = dashboard
    report = await execute_scan(scan_request(
        origin + "/challenge", max_pages=1, assertions=[
            {"kind": "http", "path": "/challenge"}, {"kind": "dom", "path": "/challenge", "selector": "main"},
            {"kind": "api", "path": "/api/read"},
        ],
    ))
    assert report["assertion_summary"] == {"PASS": 0, "FAIL": 0, "NOT_TESTED": 3}
