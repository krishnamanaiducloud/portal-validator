"""Synthetic reporting must survive restarts, limits, denial and scanner errors."""
import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient

from app import main
from app.main import ScanRequest
from app.synthetics import History, Monitor, SyntheticService, sample


def spec(**options):
    return Monitor.model_validate({"name": "catalog", "target": "https://example.test/", **options})


def result(app="HEALTHY", access="ACCESSIBLE", count=1, connection="REACHABLE"):
    return {
        "scan_status": "COMPLETED", "target": "https://example.test/?token=fixture-private",
        "checks": {"browser": {"outcome": "PASS" if access == "ACCESSIBLE" else "BLOCKED" if access == "BLOCKED" else "ERROR"},
                   "health_endpoint": {"outcome": "NOT_TESTED", "reason": "NOT_CONFIGURED"}},
        "health_metrics": {"connectivity": {"status": connection}, "application_health": {"status": app},
                           "content_accessibility": {"status": access}, "validation_coverage": {"validated": count}},
        "assertion_results": [{"kind": "api", "endpoint": "/api/items", "outcome": "PASS", "method": "GET",
                               "observed_value": "fixture-private", "response_ms": 52}],
    }


@pytest.mark.parametrize("options", [
    {"interval_seconds": 0}, {"interval_seconds": 14}, {"timeout_seconds": 10000},
    {"retention": 1}, {"name": "../foo"}, {"target": "file:///etc/passwd"},
    {"target": "https://user:password@example.test/"}, {"target": "https://example.test/?code=private"},
    {"target": "https://example.test/delete"}, {"target": "http://example.test:25"},
    {"allow_private_networks": "yes"}, {"allow_mutations": True}, {"authentication": {"mode": "basic"}},
])
def test_invalid_schedules_fail_closed(options):
    with pytest.raises(ValueError):
        spec(**options).request(ScanRequest)


def test_monitor_never_automates_forms_or_replays_credentials():
    req = spec().request(ScanRequest)
    assert not any((req.allow_mutations, req.auto_allow_read_only_posts, req.auto_allow_session_renewal,
                    req.max_discovery_scrolls, req.max_navigation_actions, req.check_links, req.probe_retries))
    assert req.max_pages == 1 and req.authentication.mode == "none"


@pytest.mark.parametrize("args,expected", [
    ((), "UP"), (("DEGRADED",), "DEGRADED"), (("UNHEALTHY", "UNKNOWN"), "DOWN"),
    (("UNKNOWN", "BLOCKED", 0), "RESTRICTED"), (("HEALTHY", "BLOCKED", 0), "RESTRICTED"),
    (("UNKNOWN", "UNKNOWN", 0), "UNKNOWN"), (("UNKNOWN", "UNKNOWN", 0, "FAILURE"), "UNREACHABLE"),
])
def test_only_observed_views_can_be_available(args, expected):
    row = sample(result(*args))
    assert row["state"] == expected and "fixture-private" not in json.dumps(row)


def test_missing_assertions_and_unavailable_health_endpoints_cannot_pass():
    raw = result()
    raw["assertion_summary"] = {"NOT_TESTED": 1}
    assert sample(raw)["state"] == "UNKNOWN"
    raw.pop("assertion_summary")
    raw["checks"]["health_endpoint"] = {"outcome": "NOT_TESTED", "reason": "FORBIDDEN"}
    assert sample(raw)["state"] == "UNKNOWN"
    raw["summary"] = {"api_requests_challenged": 1}
    assert sample(raw)["state"] == "RESTRICTED"


def store(history, monitor, now, state):
    assert history.reserve(monitor, now)
    assert history.record(monitor, now, {"state": state, "endpoints": []})


def test_incident_threshold_unknown_gap_and_consecutive_recovery(tmp_path):
    monitor = spec(interval_seconds=15, open_after=2, recover_after=2)
    db = tmp_path / "history.db"
    history = History(db)
    for i, state in enumerate(["DOWN", "DOWN", "RESTRICTED", "UNKNOWN", "UP"]):
        store(history, monitor, i * 20, state)
    history = History(db)
    data = history.report(monitor, 100)
    assert data["status"] == "STALE"
    assert {i["kind"] for i in data["incidents"] if not i["resolved"]} == {"AVAILABILITY", "COVERAGE"}
    assert data["summary"]["observed"] == 3
    assert data["summary"]["coverage_percent"] == 60 and data["summary"]["availability_percent"] == 33.33
    store(history, monitor, time.time(), "DEGRADED")
    after = history.report(monitor, 100)
    assert all(row["resolved"] for row in after["incidents"])
    assert after["summary"]["availability_percent"] == 50
    assert after["status"] == "DEGRADED"


def test_lease_excludes_second_worker_and_rejects_late_result(tmp_path):
    one = History(tmp_path / "db")
    two = History(tmp_path / "db")
    monitor = spec(interval_seconds=15)
    assert one.reserve(monitor, 100)
    assert not two.reserve(monitor, 101)
    assert two.reserve(monitor, 200)
    assert not one.record(monitor, 201, {"state": "DOWN"})
    assert two.record(monitor, 202, {"state": "UP", "endpoints": []})
    assert not one.reserve(monitor, 210)
    assert one.reserve(monitor, 217)


def test_retention_and_series_do_not_mix_observations(tmp_path):
    history = History(tmp_path / "history")
    rule = {"kind": "json", "path": "/api/items", "json_pointer": "/ok", "equals": True}
    monitor = spec(interval_seconds=15, retention=20, assertions=[rule])
    for index in range(30):
        store(history, monitor, index * 20, "RESTRICTED")
    rows = history.report(monitor, 100)
    assert len(rows["history"]) == 20
    assert rows["summary"]["availability_percent"] is None and rows["summary"]["coverage_percent"] == 0
    other = spec(interval_seconds=15, retention=20, assertions=[{**rule, "equals": False}])
    assert history.report(other, 100)["history"] == []


@pytest.mark.asyncio
async def test_tick_handles_failure_privately_and_shuts_down(tmp_path):
    async def broken(_):
        raise RuntimeError("fixture-private")

    service = SyntheticService([spec()], ScanRequest, broken, lambda _: None, tmp_path / "db")
    await service.start()
    try:
        for _ in range(100):
            if (await service.overview())[0]["status"] == "UNKNOWN":
                break
            await asyncio.sleep(0.01)
        data = await service.detail("catalog")
        assert data["history"][0]["reason"] == "MONITOR_ERROR"
        assert "fixture-private" not in json.dumps(data)
        assert not await service.tick(spec())
    finally:
        await service.stop()
    assert all(task.done() for task in service.tasks)


def test_synthetic_api_is_disabled_without_an_operator_file(monkeypatch):
    monkeypatch.delenv("SYNTHETIC_MONITORS_FILE", raising=False)
    with TestClient(main.app) as client:
        assert client.get("/api/monitors").json() == {"enabled": False, "monitors": []}
        assert client.post("/api/monitors", json={}).status_code == 405
        assert client.get("/api/monitors/catalog").status_code == 404


def test_readonly_monitor_api_history_and_failure_redaction(tmp_path, monkeypatch):
    path = tmp_path / "monitors.json"
    path.write_text(json.dumps([{"name": "catalog", "target": "https://example.test/"}]))
    monkeypatch.setenv("SYNTHETIC_MONITORS_FILE", str(path))
    monkeypatch.setenv("SYNTHETIC_HISTORY_DB", str(tmp_path / "db"))

    async def fake(_):
        return result()

    monkeypatch.setattr(main, "execute_scan", fake)
    with TestClient(main.app) as client:
        for _ in range(100):
            if client.get("/api/monitors").json()["monitors"][0]["status"] == "UP":
                break
            time.sleep(0.01)
        data = client.get("/api/monitors/catalog?limit=1").json()
        assert data["status"] == "UP" and data["endpoints"][1]["latest"]["response_ms"] == 52
        assert "fixture-private" not in json.dumps(data)
        assert client.get("/api/monitors/catalog?limit=1001").status_code == 400
        assert client.get("/api/monitors/no-such").status_code == 404
    assert b"fixture-private" not in (tmp_path / "db").read_bytes()
    path.write_text('[{"name":"fixture-private","target":"bad"}]')
    with pytest.raises(RuntimeError) as exc, TestClient(main.app):
        pass
    assert "fixture-private" not in str(exc.value)
