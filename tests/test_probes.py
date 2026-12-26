"""Transport/health integration tests. All sockets terminate on a local fixture."""

import asyncio
import json
import shutil
import ssl
import subprocess
import time
from contextlib import asynccontextmanager

import pytest

from app import probes, security
from app.probes import check_health_endpoint, run_probes
from app.security import DestinationError


pytestmark = pytest.mark.asyncio


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL is required to generate the ephemeral TLS fixture")
    directory = tmp_path_factory.mktemp("probe-certificate")
    key, pem = directory / "key.pem", directory / "cert.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=portal.test", "-addext", "subjectAltName=DNS:portal.test",
        "-keyout", str(key), "-out", str(pem),
    ], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem, key)
    return pem, context


@asynccontextmanager
async def site(monkeypatch, routes, cert=None):
    """Only the test DNS stub opts into loopback. Production rules stay intact."""
    requests = []
    lookups = []

    async def resolve(host, allow_private):
        lookups.append((host, allow_private))
        if host not in {"portal.test", "www.portal.test", "wrong.test"}:
            raise DestinationError("NETWORK_ERROR", "unapproved")
        return ["127.0.0.1"]

    async def serve(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            requests.append((time.perf_counter(), head))
            path = head.split()[1].decode()
            status, headers, body = routes[path]
            writer.write(f"HTTP/1.1 {status} Status\r\n{headers}Connection: close\r\n\r\n".encode() + body)
            await writer.drain()
            if "X-Stall" in headers:
                await reader.read()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass  # TCP-only and TLS-only handshakes intentionally send no request.
        finally:
            writer.close()

    if cert:
        monkeypatch.setenv("SSL_CERT_FILE", str(cert[0]))
    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=cert[1] if cert else None)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(security, "ALLOWED_PORTS", {*security.ALLOWED_PORTS, port})
    monkeypatch.setattr(probes, "resolve_and_validate", resolve)
    async with server:
        yield f"{'https' if cert else 'http'}://portal.test:{port}", requests, lookups


@pytest.mark.parametrize("status,classification", [
    (200, "SUCCESS"), (301, "REDIRECT_PERMANENT"), (302, "REDIRECT_TEMPORARY"),
    (401, "AUTHENTICATION_REQUIRED"), (403, "FORBIDDEN"), (404, "NOT_FOUND"), (429, "RATE_LIMITED"),
    (500, "SERVER_ERROR"), (503, "SERVER_ERROR"),
])
async def test_transport_reachability_is_independent_of_status(monkeypatch, status, classification):
    async with site(monkeypatch, {"/": (status, "Set-Cookie: private-cookie\r\n", b"fixture-body")}) as (
        url, requests, lookups,
    ):
        result = await run_probes(url, max_redirects=0, retries=3)
    assert result["dns"]["outcome"] == result["tcp"]["outcome"] == "PASS"
    assert result["tls"]["reason"] == "PLAIN_HTTP"
    assert result["service_status"]["reason"] == "NO_PROVIDER"
    assert result["http"]["outcome"] == "PASS"
    assert result["http"]["status"] == status
    assert result["http"]["classification"] == classification
    assert result["http"]["attempts"] == len(requests) == 1
    assert lookups == [("portal.test", False)]
    assert b"Host: portal.test:" in requests[0][1]
    assert b"Cookie:" not in requests[0][1] and b"Authorization:" not in requests[0][1]
    assert all(secret not in json.dumps(result) for secret in ("private-cookie", "fixture-body", "127.0.0.1"))


@pytest.mark.parametrize("status,headers,body", [
    (200, "Cf-MiTiGaTeD: Challenge\r\n", b""), (403, "cf-mitigated: challenge\r\n", b""),
    (302, "CF-Mitigated: challenge\r\ncf-mitigated: other\r\nLocation: /never-follow\r\n", b""),
    (200, "cF-miTigAtEd: challenge, challenge\r\n", b'{"status":"healthy"}'),
    (403, "CF-Mitigated: other\r\nCf-Mitigated: other,\tChALLeNGe  \r\n", b""),
    (503, "CF-Mitigated: CHALLENGE,other\r\ncf-mitigated: other\r\n", b""),
    (200, "", b"<FORM action='/check' ID \n = \t'challenge-form'><script src='/cdn-cgi/challenge-platform/a'>"),
    (503, "", b'<form id="challenge-form"></form><script src="/cdn-cgi/challenge-platform/"></script>'),
])
async def test_challenge_keeps_dns_tcp_verified_tls(monkeypatch, cert, status, headers, body):
    async with site(monkeypatch, {"/": (status, headers, body)}, cert) as (url, requests, _):
        result = await run_probes(url, retries=2)
    assert all(result[stage]["outcome"] == "PASS" for stage in ("dns", "tcp", "tls", "http"))
    assert result["tls"]["verified"] and result["tls"]["version"].startswith("TLS")
    assert result["http"]["classification"] == "CHALLENGE_REQUIRED"
    assert len(requests) == 1


@pytest.mark.parametrize("status,expected", [(200, "SUCCESS"), (403, "FORBIDDEN"), (503, "SERVER_ERROR")])
async def test_similar_header_values_do_not_override_http_status(monkeypatch, status, expected):
    headers = "Cf-Mitigated: not-challenge, challenge-like\r\nCF-MITIGATED: other\r\n"
    async with site(monkeypatch, {"/": (status, headers, b"challenge-form")}) as (url, requests, _):
        result = await run_probes(url, retries=0)
    assert result["http"]["classification"] == expected
    assert len(requests) == 1


async def test_tls_hostname_is_verified_without_fallback(monkeypatch, cert):
    async with site(monkeypatch, {}, cert) as (url, requests, _):
        result = await run_probes(url.replace("portal.test", "wrong.test"), retries=3)
    assert result["tcp"]["outcome"] == "PASS"
    for stage in ("tls", "http"):
        assert result[stage]["reason"] == "CERTIFICATE_INVALID"
        assert result[stage]["attempts"] == 1
    assert not requests


async def test_revalidate_each_redirect_and_limit_rate(monkeypatch):
    routes = {
        "/": (301, "Location: /move\r\nSet-Cookie: never-forward\r\n", b""),
        "/move": (302, "Location: /landing?from=private-value\r\n", b""),
        "/landing?from=private-value": (200, "", b"<p>landing</p>"),
    }
    async with site(monkeypatch, routes) as (url, requests, lookups):
        result = await run_probes(url, min_interval_ms=50, max_redirects=2)
    assert [item["status"] for item in result["http"]["history"]] == [301, 302, 200]
    assert len(requests) == len(lookups) == 3
    assert requests[-1][0] - requests[0][0] >= 0.08
    assert all(b"Cookie:" not in request for _, request in requests)
    assert "private-value" not in json.dumps(result)


@pytest.mark.parametrize("location,reason", [
    ("/", "REDIRECT_LOOP"), ("http://169.254.169.254/", "REDIRECT_DENIED"),
    ("//other.example/", "REDIRECT_DENIED"), ("http://portal.test:8080/other", "REDIRECT_DENIED"),
    ("http://user:pass@portal.test/", "REDIRECT_DENIED"), ("/%6cogout", "REDIRECT_DENIED"),
    ("/callback?token=never-forward", "REDIRECT_DENIED"), ("file:///secret", "REDIRECT_DENIED"),
])
async def test_unsafe_redirect_preserves_evidence_without_fetching(monkeypatch, location, reason):
    routes = {"/": (302, f"Location: {location}\r\n", b"")}
    async with site(monkeypatch, routes) as (url, requests, lookups):
        result = await run_probes(url, min_interval_ms=0)
    assert result["http"]["status"] == 302
    assert result["http"]["redirect_stop"] == reason
    assert len(requests) == len(lookups) == 1
    assert "never-forward" not in json.dumps(result)


async def test_dns_rebinding_denied_before_second_connection(monkeypatch):
    async with site(monkeypatch, {"/": (302, "Location: /again\r\n", b"")}) as (url, requests, lookups):
        first = probes.resolve_and_validate

        async def changing_answer(host, allow_private):
            if lookups:
                return security.validate_resolved_addresses({"169.254.169.254"}, allow_private)
            return await first(host, allow_private)

        monkeypatch.setattr(probes, "resolve_and_validate", changing_answer)
        result = await run_probes(url, min_interval_ms=0)
    assert result["http"]["redirect_stop"] == "NETWORK_POLICY"
    assert result["http"]["status"] == 302
    assert len(requests) == 1


async def test_ambiguous_redirect_cannot_choose_a_destination(monkeypatch):
    routes = {"/": (302, "Location: /one\r\nLocation: /two\r\n", b"")}
    async with site(monkeypatch, routes) as (url, requests, _):
        result = await run_probes(url, min_interval_ms=0)
    assert result["http"]["redirect_stop"] == "REDIRECT_DENIED"
    assert len(requests) == 1


@pytest.mark.parametrize("suffix,reason", [
    ("/delete?x=1", "UNSAFE_ACTION"), ("/callback?%63ode=hidden", "SENSITIVE_URL"),
])
async def test_no_duplicate_sensitive_or_mutating_get(monkeypatch, suffix, reason):
    async with site(monkeypatch, {}) as (url, requests, _):
        result = await run_probes(url + suffix)
    assert result["tcp"]["outcome"] == "PASS"
    assert result["http"]["reason"] == reason
    assert not requests


@pytest.mark.parametrize("target", [
    "http://127.0.0.1/", "https://[::1]/", "http://169.254.169.254/",
    "http://127.1/", "http://[::ffff:127.0.0.1]/", "http://100.100.100.200/",
    "file:///etc/passwd", "http://user:secret@portal.test/", "https://portal.test:22/",
])
async def test_blocked_addresses_and_invalid_targets_never_connect(monkeypatch, target):
    async def forbidden(*args, **kwargs):
        pytest.fail("unexpected connection")

    monkeypatch.setattr(probes, "_connect", forbidden)
    result = await run_probes(target, allow_private=True, retries=0)
    assert result["dns"]["outcome"] == "NOT_TESTED"
    assert result["tcp"]["attempts"] == result["http"]["attempts"] == 0
    assert "secret" not in json.dumps(result)


async def test_stall_after_http_status_never_retries_or_discards_response(monkeypatch):
    async with site(monkeypatch, {"/": (429, "X-Stall: 1\r\n", b"")}) as (url, requests, _):
        result = await run_probes(url, timeout_ms=250, retries=3)
    assert result["http"]["status"] == 429 and len(requests) == 1


async def test_cancelled_probe_preserves_completed_stages(monkeypatch):
    stalled = asyncio.Event()
    observed = {}

    async def wait_for_cancellation(*args, **kwargs):
        stalled.set()
        await asyncio.sleep(60)

    async with site(monkeypatch, {}) as (url, _, _):
        monkeypatch.setattr(probes, "_get", wait_for_cancellation)
        task = asyncio.create_task(run_probes(url, progress=observed))
        async with asyncio.timeout(2):
            await stalled.wait()
            while "tcp" not in observed:
                await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert observed["dns"]["outcome"] == observed["tcp"]["outcome"] == "PASS"
    assert observed["tls"]["reason"] == "PLAIN_HTTP"
    assert "http" not in observed


async def test_concurrent_callers_share_the_per_host_rate_limit():
    async def start(host):
        await probes.pace_http(host, 50)
        return time.perf_counter()

    times = sorted(await asyncio.gather(start("PORTAL.test."), start("portal.test"), start("portal.test")))
    assert all(later - earlier >= 0.045 for earlier, later in zip(times, times[1:]))


async def test_unexpected_failure_cannot_erase_healthy_siblings(monkeypatch):
    async def unavailable(*args, **kwargs):
        raise RuntimeError("private-error")

    async with site(monkeypatch, {"/": (200, "", b"")}) as (url, requests, _):
        monkeypatch.setattr(probes, "_handshake", unavailable)
        result = await run_probes(url, retries=1)
    assert result["tcp"]["outcome"] == "ERROR"
    assert result["http"]["status"] == 200 and len(requests) == 1
    assert "private-error" not in json.dumps(result)


async def test_deadline_preserves_completed_observations_and_limits_retries(monkeypatch):
    async def stalled(*args, **kwargs):
        await asyncio.sleep(10)

    async with site(monkeypatch, {}) as (url, _, _):
        monkeypatch.setattr(probes, "_get", stalled)
        start = time.perf_counter()
        result = await run_probes(url, timeout_ms=5000, retries=3, deadline=start + 0.2)
    assert time.perf_counter() - start < 1.0
    assert result["dns"]["outcome"] == result["tcp"]["outcome"] == "PASS"
    assert result["http"]["reason"] == "TIMEOUT"
    assert result["http"]["attempts"] == 1


async def test_only_transient_connect_errors_are_retried(monkeypatch):
    async def unavailable(*args, **kwargs):
        raise ConnectionRefusedError("sensitive-socket-diagnostic")

    async with site(monkeypatch, {"/": (200, "", b"")}) as (url, requests, _):
        monkeypatch.setattr(probes, "_handshake", unavailable)
        result = await run_probes(url, retries=1)
    assert result["tcp"]["attempts"] == 2 and result["tcp"]["outcome"] == "FAIL"
    assert result["http"]["status"] == 200 and len(requests) == 1
    assert "sensitive-socket-diagnostic" not in json.dumps(result)


async def test_official_status_is_independent_public_only_and_credential_free(monkeypatch, cert):
    payload = b'{"status":{"indicator":"major","description":"untrusted content"}}'
    async with site(monkeypatch, {"/status": (200, "", payload)}, cert) as (url, requests, lookups):
        async def resolve(host, allow_private):
            lookups.append((host, allow_private))
            if host == "udemy.com":
                raise DestinationError("DNS_ERROR", "unavailable")
            assert host == "portal.test"
            return ["127.0.0.1"]

        assert probes.OFFICIAL_STATUS["udemy.com"] == "https://status.udemy.com/api/v2/status.json"
        monkeypatch.setattr(probes, "resolve_and_validate", resolve)
        monkeypatch.setitem(probes.OFFICIAL_STATUS, "udemy.com", url + "/status")
        result = await run_probes("https://udemy.com", allow_private=True, retries=0)
    assert result["dns"]["outcome"] == "FAIL"
    assert result["http"]["outcome"] == "NOT_TESTED"
    assert result["service_status"]["indicator"] == "major"
    assert result["service_status"]["source"] == url
    assert "untrusted content" not in json.dumps(result)
    assert ("portal.test", False) in lookups
    assert len(requests) == 1 and b"Authorization" not in requests[0][1]


@pytest.mark.parametrize("source,reason", [
    ("http://portal.test/api/v2/status.json", "INVALID_PROVIDER"),
    ("https://user:pass@portal.test/api/v2/status.json", "INVALID_PROVIDER"),
    ("https://portal.test/?token=hidden", "INVALID_PROVIDER"),
    ("https://169.254.169.254/meta", "NETWORK_POLICY"),
])
async def test_status_configuration_cannot_enable_private_or_insecure_fetch(monkeypatch, source, reason):
    async with site(monkeypatch, {"/": (200, "", b"")}) as (url, requests, _):
        result = await run_probes(url, status_url=source, allow_private=True)
    assert result["service_status"]["reason"] == reason
    assert result["http"]["status"] == 200 and len(requests) == 1


@pytest.mark.parametrize("status,headers,body", [
    (200, "", b"not-json"), (200, "cf-mitigated: challenge\r\n", b'{"status":{"indicator":"none"}}'),
    (200, "", b'{"status":{"indicator":"attacker-controlled"}}'), (302, "Location: /ignored\r\n", b""),
])
async def test_status_requires_known_indicator_and_never_follows_redirects(monkeypatch, cert, status, headers, body):
    async with site(monkeypatch, {"/status": (status, headers, body)}, cert) as (url, requests, _):
        result = await run_probes(url + "/logout", status_url=url + "/status", min_interval_ms=0)
    assert result["service_status"]["reason"] == "INVALID_STATUS_RESPONSE"
    assert "attacker-controlled" not in json.dumps(result)
    assert len(requests) == 1


@pytest.mark.parametrize("status,headers,body,outcome", [
    (200, "", b'{"status":"ok"}', "PASS"), (200, "", b'{"status":" UP "}', "PASS"),
    (200, "", b'{"status":"healthy"}', "PASS"), (200, "", b'{"status":"DOWN"}', "FAIL"),
    (200, "", b'{"status":"unhealthy"}', "FAIL"), (200, "", b'{"status":"error"}', "FAIL"),
    (200, "", b'{"status":"unknown"}', "NOT_TESTED"), (200, "", b"HTML login form", "NOT_TESTED"),
    (200, "cf-mitigated: challenge\r\n", b'{"status":"ok"}', "NOT_TESTED"),
    (200, "Cf-Mitigated: challenge, CHALLENGE\r\n", b'{"status":"healthy"}', "NOT_TESTED"),
    (503, "", b"<form id = 'challenge-form'></form><script src='/cdn-cgi/challenge-platform/a'>", "NOT_TESTED"),
    (503, "cf-mitigated: challenge\r\n", b"", "NOT_TESTED"),
    (401, "", b"", "NOT_TESTED"), (403, "", b"", "NOT_TESTED"), (429, "", b"", "NOT_TESTED"),
    (302, "Location: /private\r\n", b"", "NOT_TESTED"), (502, "", b"", "FAIL"),
])
async def test_authorized_endpoint_requires_explicit_health_evidence(monkeypatch, cert, status, headers, body, outcome):
    async with site(monkeypatch, {"/health": (status, headers, body)}, cert) as (url, requests, _):
        result = await check_health_endpoint(
            url + "/health", headers={"Authorization": "Bearer fixture-only"}, allow_private=False,
            timeout_ms=3000, deadline=time.perf_counter() + 4,
        )
    assert result["outcome"] == outcome
    assert result["status"] == status
    assert result["attempts"] == len(requests) == 1
    assert b"Authorization: Bearer fixture-only" in requests[0][1]
    assert "fixture-only" not in json.dumps(result)


@pytest.mark.parametrize("url,headers", [
    ("http://portal.test/", {}), ("https://portal.test/", {"Host": "forged.test"}),
    ("https://portal.test/", {"X-Foo": "token\r\nX-Bar: injected"}),
    ("https://portal.test/", {"Transfer-Encoding": "chunked"}),
])
async def test_unsafe_health_configuration_is_rejected_before_dns(monkeypatch, url, headers):
    async def forbidden(*args):
        pytest.fail("unexpected DNS lookup")

    monkeypatch.setattr(probes, "resolve_and_validate", forbidden)
    result = await check_health_endpoint(
        url, headers=headers, allow_private=True, timeout_ms=2000, deadline=time.perf_counter() + 3,
    )
    assert result["outcome"] == "NOT_TESTED" and result["attempts"] == 0
