"""Security boundary tests. Only loopback listeners and stubbed scans are used."""
import base64
import io
import json
import logging
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from threading import Thread
import time

from fastapi.testclient import TestClient
import pytest
import uvicorn

import app.dashboard_auth as auth
from app.logging_config import LOGGER
from app import main
from app.scans import ScanRegistry


@pytest.fixture(scope="module")
def credentials():
    return {name: (secrets.token_urlsafe(24), role) for name, role in (
        ("reader", "viewer"), ("alice", "operator"), ("bob", "operator"), ("manager", "admin"),
    )}


@pytest.fixture(scope="module")
def users(credentials):
    return {"users": [
        {"name": name, "role": role, "password_hash": auth.password_hash(password)}
        for name, (password, role) in credentials.items()
    ]}


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    for key in ("SECURE_MODE", "USERS_FILE", "ALLOWED_CIDRS", "ALLOWED_HOSTS", "TRUSTED_PROXY_CIDRS"):
        monkeypatch.delenv("PORTAL_VALIDATOR_" + key, raising=False)
    monkeypatch.delenv("SYNTHETIC_MONITORS_FILE", raising=False)
    monkeypatch.setattr(main, "SCAN_REGISTRY", ScanRegistry())


@pytest.fixture
def secure(users, tmp_path, monkeypatch):
    path = tmp_path / "users.json"
    path.write_text(json.dumps(users))
    monkeypatch.setenv("PORTAL_VALIDATOR_SECURE_MODE", "true")
    monkeypatch.setenv("PORTAL_VALIDATOR_USERS_FILE", str(path))
    return path


def local_client(ip="127.0.0.1", url="http://localhost"):
    return TestClient(main.app, base_url=url, client=(ip, 50000))


@pytest.fixture
def client(secure):
    with local_client() as session:
        yield session


def login(credentials, name="alice"):
    return name, credentials[name][0]


def test_legacy_mode_is_explicitly_available(monkeypatch):
    for mode in (None, "false"):
        if mode:
            monkeypatch.setenv("PORTAL_VALIDATOR_SECURE_MODE", mode)
        with local_client() as client:
            assert client.get("/").status_code == 200
            assert client.get("/api/monitors").status_code == 200
            assert client.get("/healthz").json()["version"] == main.app.version


@pytest.mark.parametrize("key,value", [
    ("SECURE_MODE", "maybe"), ("SECURE_MODE", ""), ("SECURE_MODE", "false"),
    ("ALLOWED_CIDRS", "bad"), ("ALLOWED_CIDRS", ""), ("ALLOWED_CIDRS", "10.2.3.4/8"),
    ("TRUSTED_PROXY_CIDRS", "not-an-ip"), ("ALLOWED_HOSTS", "*.example.test"),
    ("ALLOWED_HOSTS", "https://portal.invalid"), ("ALLOWED_HOSTS", "portal.invalid:8080"),
    ("ALLOWED_HOSTS", "localhost,"), ("USERS_FILE", ""), ("USERS_FILE", "/missing/dashboard/users.json"),
])
def test_bad_security_environment_aborts_startup(secure, monkeypatch, key, value):
    monkeypatch.setenv("PORTAL_VALIDATOR_" + key, value)
    with pytest.raises(auth.DashboardConfigurationError), local_client():
        pytest.fail("Invalid credentials or policy must abort startup")


@pytest.mark.parametrize("raw", [
    b"", b"\xff", b"{broken", b"{}", b'{"users":[]}', b'{"users":null}',
    b'{"users":[null]}', b'{"users":[{"name":"reader","password":"plaintext-do-not-echo"}]}',
    b'{"users":[{"name":"reader","role":"operator","password_hash":"plaintext-do-not-echo"}]}',
    b'{"users":[{"name":1,"role":"viewer","password_hash":""}]}',
    b'{"users":[{"name":"reader","role":"root","password_hash":""}]}',
    b'{"users":[],"users":[]}', b" " * 65537,
])
def test_invalid_credentials_are_rejected_without_disclosure(secure, raw):
    secure.write_bytes(raw)
    with pytest.raises(auth.DashboardConfigurationError) as failure:
        auth.load_dashboard_access()
    assert "plaintext-do-not-echo" not in str(failure.value)


def test_duplicate_identities_extra_fields_and_weak_rounds_fail_closed(secure, users):
    record = users["users"][0]
    for rows in ([record, record], [dict(record, password="extra")],
                 [dict(record, password_hash=record["password_hash"].replace("$600000$", "$1$"))]):
        secure.write_text(json.dumps({"users": rows}))
        with pytest.raises(auth.DashboardConfigurationError):
            auth.load_dashboard_access()


def test_dashboard_cli_round_trip_and_no_password_echo(secure, credentials):
    password = credentials["reader"][0]
    command = [sys.executable, "-m", "app.dashboard_auth", "--user", "sample",
               "--role", "viewer", "--password-stdin"]
    result = subprocess.run(command, input=password + "\n", capture_output=True, text=True, timeout=30)
    assert result.returncode == 0
    assert password not in result.stdout + result.stderr
    secure.write_text(result.stdout)
    with local_client() as client:
        assert client.get("/", auth=("sample", password)).status_code == 200
    result = subprocess.run(command, input="short\n", capture_output=True, text=True, timeout=30)
    assert result.returncode != 0 and not result.stdout and "short" not in result.stderr


def test_projected_secret_file_and_no_lifespan_downgrade(secure, monkeypatch):
    assert local_client().get("/").status_code == 503
    projection = secure.with_name("mounted.json")
    try:
        projection.symlink_to(secure)
    except OSError:
        pytest.skip("Creating symlinks is unavailable in this environment")
    monkeypatch.setenv("PORTAL_VALIDATOR_USERS_FILE", str(projection))
    with local_client() as client:
        assert client.get("/").status_code == 401


@pytest.mark.parametrize("path", [
    "/", "/static/app.js", "/static/index.html", "/api/auth-profiles", "/api/scan-settings",
    "/api/diagnostics/build", "/api/monitors", "/api/monitors/test", "/api/scans/fake",
    "/api/scans/fake/report", "/healthz/", "/unknown",
])
def test_only_health_is_anonymous(client, path):
    response = client.get(path)
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Basic ")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    assert client.get("/healthz").json() == {"status": "ok"}


@pytest.mark.parametrize("path", ["/api/scan", "/api/scans", "/api/scans/fake/cancel"])
def test_unauthenticated_and_viewer_denied_before_body_validation(client, credentials, path):
    assert client.post(path, content=b"malformed").status_code == 401
    assert client.post(path, auth=login(credentials, "reader"), content=b"malformed").status_code == 403


def test_basic_auth_rejects_invalid_credentials_and_does_not_confuse_cached_identities(client, credentials):
    for header in ("Bearer test", "Basic x", "Basic !", "Basic /w==", "Basic bWlzc2luZw=="):
        assert client.get("/", headers={"Authorization": header}).status_code == 401
    assert client.get("/", auth=login(credentials)).status_code == 200
    password = credentials["alice"][0]
    assert client.get("/", auth=("alice", password + "x")).status_code == 401
    assert client.get("/", auth=("bob", password)).status_code == 401
    assert client.get("/", auth=("unknown", password)).status_code == 401
    limited = client.get("/", auth=login(credentials))
    assert limited.status_code == 429 and limited.headers["retry-after"] == "60"


def test_body_size_limit_checks_declared_and_streamed_data(client, credentials):
    session = login(credentials)
    assert client.post("/api/scans", auth=session, content=b"x" * (2**20 + 1)).status_code == 413
    assert client.post("/api/scans", auth=session, content=iter([b"x" * 2**20, b"+"])).status_code == 413
    assert client.post("/api/scans", auth=session, content=b"{}", headers={"Content-Type": "text/plain"}).status_code == 415
    assert client.post("/api/scans", auth=session, json={}).status_code == 422
    assert client.delete("/api/scans", auth=session).status_code == 405


@pytest.mark.parametrize("headers", [
    {"Origin": "null"}, {"Origin": "https://localhost"}, {"Origin": "http://localhost:12345"},
    {"Origin": "http://localhost.evil.invalid"}, {"Sec-Fetch-Site": "same-site"},
    {"Origin": "http://localhost", "Sec-Fetch-Site": "cross-site"},
])
def test_cross_origin_creation_and_cancellation_denied(client, credentials, headers):
    for path in ("/api/scans", "/api/scans/test/cancel"):
        assert client.post(path, json={}, headers=headers, auth=login(credentials)).status_code == 403
    assert client.post("/api/scans/test/cancel", headers={"Origin": "http://localhost"},
                       auth=login(credentials)).status_code == 404


@pytest.mark.parametrize("headers", [
    {"Host": "evil.invalid"}, {"Host": "localhost@evil.invalid"}, {"Host": "localhost:65536"},
    {"Host": "localhost:0"}, {"X-Forwarded-For": "127.0.0.1"}, {"Forwarded": "for=127.0.0.1"},
    {"X-Forwarded-Proto": "https"},
])
def test_host_and_proxy_spoofing_denied(client, headers):
    assert client.get("/", headers=headers).status_code == 403
    assert client.get("/healthz", headers=headers).json() == {"status": "ok"}


def test_duplicate_headers_fail_closed(client):
    for name in ("Authorization", "Host", "X-Forwarded-For"):
        assert client.get("/", headers=[(name, "localhost"), (name, "localhost")]).status_code == 400


def test_direct_client_cidr_and_tls_enforcement(secure, monkeypatch):
    with local_client("192.0.2.15", "https://localhost") as client:
        assert client.get("/").status_code == 403
        assert client.get("/healthz", headers={"Host": "10.1.22.33:8080"}).status_code == 200
    monkeypatch.setenv("PORTAL_VALIDATOR_ALLOWED_CIDRS", "192.0.2.0/28,2001:db8::/64")
    monkeypatch.setenv("PORTAL_VALIDATOR_ALLOWED_HOSTS", "dashboard.example.test")
    for ip, scheme, expected in (
        ("192.0.2.15", "http", 403), ("192.0.2.15", "https", 401), ("::ffff:192.0.2.15", "https", 401),
        ("192.0.2.16", "https", 403), ("2001:db8::5", "https", 401),
    ):
        with local_client(ip, scheme + "://dashboard.example.test:8443") as client:
            assert client.get("/").status_code == expected


def test_trusted_proxy_requires_single_overwritten_client_and_https(secure, monkeypatch, credentials):
    monkeypatch.setenv("PORTAL_VALIDATOR_TRUSTED_PROXY_CIDRS", "10.1.2.4/32")
    monkeypatch.setenv("PORTAL_VALIDATOR_ALLOWED_CIDRS", "192.0.2.0/24")
    monkeypatch.setenv("PORTAL_VALIDATOR_ALLOWED_HOSTS", "portal.example.test")
    headers = {"X-Forwarded-For": "192.0.2.15", "X-Forwarded-Proto": "https"}
    with local_client("10.1.2.4", "http://portal.example.test") as client:
        for values in ({}, {"X-Forwarded-For": "192.0.2.15"}, {"X-Forwarded-Proto": "https"},
                       {**headers, "X-Forwarded-For": "192.0.2.15, 192.0.2.67"},
                       {**headers, "X-Forwarded-For": "198.51.100.5"},
                       {**headers, "X-Forwarded-Proto": "http"}):
            assert client.get("/", headers=values).status_code == 403
        assert client.get("/", headers=headers, auth=login(credentials)).status_code == 200
        assert client.post("/api/scans", json={}, auth=login(credentials), headers={
            **headers, "Origin": "https://portal.example.test",
        }).status_code == 422
    with local_client("10.1.2.5", "http://portal.example.test") as client:
        assert client.get("/", headers=headers, auth=login(credentials)).status_code == 403


@pytest.mark.parametrize("config", [
    {"allow_private_networks": True}, {"monitoring_profile": "lab"},
    {"authentication": {"mode": "storage_state", "storage_profile": "lab"}},
    {"authentication_hosts": ["login.example.test"]},
    {"approved_read_post_operations": [{"host": "example.test", "path": "/search"}]},
])
def test_operator_cannot_escalate_on_either_scan_api(client, credentials, config):
    for endpoint in ("/api/scan", "/api/scans"):
        response = client.post(endpoint, json={"target": "https://example.test", **config}, auth=login(credentials))
        assert response.status_code == 403
    assert not main.SCAN_REGISTRY._jobs


def test_mounted_profile_names_restricted_and_monitor_read_access(client, credentials, monkeypatch):
    monkeypatch.setattr(main, "discover_storage_profiles", lambda: ["internal-sso"])
    for name in ("reader", "alice", "manager"):
        account = login(credentials, name)
        assert client.get("/api/monitors", auth=account).status_code == 200
        assert client.get("/api/scan-settings", auth=account).status_code == 200
        profiles = client.get("/api/auth-profiles", auth=account).json()
        assert profiles["profiles"] == (["internal-sso"] if name == "manager" else [])


def test_ownership_enforced_before_read_report_and_cancel(client, credentials, monkeypatch):
    async def fake_scan(req, **kwargs):
        return {"summary": {"scan_completeness": "COMPLETE"}, "results": []}

    monkeypatch.setattr(main, "execute_scan", fake_scan)
    owner, admin = login(credentials), login(credentials, "manager")
    config = {"target": "https://example.test", "authentication": {"mode": "bearer", "token": "synthetic-only"}}
    assert client.post("/api/scan", json=config, auth=owner).status_code == 200
    assert client.post("/api/scan", json={**config, "allow_private_networks": True}, auth=admin).status_code == 200
    created = client.post("/api/scans", json=config, auth=owner)
    assert created.status_code == 202
    job = main.SCAN_REGISTRY.get(created.json()["scan_id"])
    assert job.owner == "alice" and "owner" not in job.snapshot()
    for key, method, success in (("status_url", "GET", 200), ("report_url", "GET", 200), ("cancel_url", "POST", 202)):
        path = created.json()[key]
        for denied in ("reader", "bob"):
            response = client.request(method, path, auth=login(credentials, denied))
            assert response.status_code == (403 if denied == "reader" and method == "POST" else 404)
        for account in (owner, admin):
            assert client.request(method, path, auth=account).status_code == success


def test_foreign_cancel_cannot_modify_live_job(client, credentials):
    job = main.SCAN_REGISTRY.create("pending")
    job.owner = "alice"
    assert client.post("/api/scans/pending/cancel", auth=login(credentials, "bob")).status_code == 404
    assert not job.cancel_requested
    assert client.post("/api/scans/pending/cancel", auth=login(credentials)).status_code == 202
    assert job.cancel_requested


def test_audit_uses_templates_without_request_values(client, credentials):
    sink = io.StringIO()
    handler = logging.StreamHandler(sink)
    LOGGER.addHandler(handler)
    marker = secrets.token_hex(12)
    try:
        assert client.get(f"/api/monitors/{marker}?value={marker}", auth=login(credentials)).status_code == 404
        assert client.get(f"/{marker}", auth=(marker, marker)).status_code == 401
        assert client.get("/api/monitors", auth=login(credentials)).status_code == 200
        assert client.post("/api/scans", json={"unknown-" + marker: marker}, auth=login(credentials)).status_code == 422
    finally:
        LOGGER.removeHandler(handler)
    logs = sink.getvalue()
    encoded = base64.b64encode(("alice:" + credentials["alice"][0]).encode()).decode()
    assert marker not in logs and credentials["alice"][0] not in logs and encoded not in logs
    rows = [json.loads(line) for line in logs.splitlines() if "DASHBOARD_AUDIT" in line]
    assert [row["status"] for row in rows] == [404, 401, 200, 422]
    assert rows[0]["route"] == "/api/monitors/{name}" and rows[1]["actor"] == "anonymous"
    assert rows[2]["actor"] == "alice" and rows[2]["role"] == "operator"


def test_real_chromium_dashboard_authentication_and_api(secure, credentials):
    from playwright.sync_api import sync_playwright

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(main.app, proxy_headers=False, access_log=False, log_config=None))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert server.started
            with sync_playwright() as pw:
                if not Path(pw.chromium.executable_path).is_file():
                    pytest.skip("Playwright Chromium not installed")
                browser = pw.chromium.launch()
                try:
                    context = browser.new_context(http_credentials={
                        "username": "reader", "password": credentials["reader"][0], "origin": origin,
                    })
                    page = context.new_page()
                    with page.expect_response("**/api/scan-settings", timeout=10000) as settings:
                        assert page.goto(origin).status == 200
                    assert settings.value.status == 200
                    assert page.locator("body").inner_text().strip()
                    assert page.evaluate("async () => (await fetch('/api/scans', {method:'POST'})).status") == 403
                    assert browser.new_context().request.get(origin).status == 401
                finally:
                    browser.close()
        finally:
            server.should_exit = True
            thread.join(timeout=10)
        assert not thread.is_alive()
