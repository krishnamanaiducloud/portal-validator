"""Independent transport observations and an optional authorized health check.

Only the small evidence dictionaries leave this module. Response bodies, headers,
redirect locations, IPs and exception text are deliberately never reported.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import ssl
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TypeVar
from urllib.parse import parse_qsl, quote, urljoin, urlsplit
from weakref import WeakKeyDictionary

import h11

from app.discovery import unsafe_discovery_url
from app.response_classification import challenge_header, classify_response
from app.security import (
    DestinationError, JWT_RE, is_sensitive_key, normalized_host, resolve_and_validate, validate_http_url,
)


# https://status.udemy.com/api documents the unauthenticated Statuspage rollup.
# Match exact hosts only. An arbitrary subdomain must not inherit a provider.
OFFICIAL_STATUS = {
    "udemy.com": "https://status.udemy.com/api/v2/status.json",
    "www.udemy.com": "https://status.udemy.com/api/v2/status.json",
}
REDIRECTS = {301, 302, 303, 307, 308}
MAX_SAMPLE = 64 * 1024
_LAST_HTTP_START: WeakKeyDictionary = WeakKeyDictionary()
_T = TypeVar("_T")


@dataclass(frozen=True)
class _Endpoint:
    url: str
    host: str
    port: int
    secure: bool
    authority: str
    path: str

    @classmethod
    def parse(cls, url: str) -> _Endpoint:
        if len(url) > 4096:
            raise ValueError("Invalid URL")
        host, port = validate_http_url(url)
        host = host.encode("idna").decode("ascii")
        if ":" in host:
            host = str(ipaddress.IPv6Address(host))
        elif not re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", host):
            raise ValueError("Invalid hostname")
        parsed = urlsplit(url)
        secure = parsed.scheme == "https"
        default_port = 443 if secure else 80
        authority = f"[{host}]" if ":" in host else host
        if port and port != default_port:
            authority += f":{port}"
        path = quote(parsed.path or "/", safe="/%:@-._~!$&'()*+,;=")
        if parsed.query:
            path += "?" + quote(parsed.query, safe="/?%:@-._~!$&'()*+,;=[]")
        return cls(f"{parsed.scheme}://{authority}{path}", host, port or default_port, secure, authority, path)

    def skip_reason(self) -> str | None:
        if unsafe_discovery_url(self.url):
            return "UNSAFE_ACTION"
        if JWT_RE.search(self.path) or any(is_sensitive_key(key) for key, _ in parse_qsl(
            urlsplit(self.url).query, keep_blank_values=True,
        )):
            # A code-bearing callback or signed URL can be single-use. Leave
            # it to the existing authenticated browser flow.
            return "SENSITIVE_URL"
        return None


def _skipped(reason: str) -> dict:
    return {"outcome": "NOT_TESTED", "attempts": 0, "elapsed_ms": 0, "reason": reason}


def _elapsed(start: float) -> int:
    return round((time.perf_counter() - start) * 1000)


async def pace_http(host: str, min_interval_ms: int) -> None:
    """Serialize HTTP starts per host across concurrent scans in this worker."""
    interval = max(0, min(min_interval_ms, 60000)) / 1000
    if not interval:
        return
    host = normalized_host(host)
    starts = _LAST_HTTP_START.setdefault(asyncio.get_running_loop(), OrderedDict())
    while True:
        now = time.perf_counter()
        wait = starts.get(host, -interval) + interval - now
        if wait <= 0:
            starts[host] = now
            starts.move_to_end(host)
            if len(starts) > 4096:
                starts.popitem(last=False)
            return
        await asyncio.sleep(wait)


@dataclass(frozen=True)
class _Budget:
    timeout: float
    deadline: float
    retries: int
    min_interval_ms: int

    async def measure(self, operation: Callable[[int, float], Awaitable[_T]], *,
                      http_host: str = "") -> tuple[dict, _T | None]:
        """Retry transport failures only. Never retry an HTTP response."""
        start = time.perf_counter()
        attempts = 0
        reason = "DEADLINE"
        outcome = "NOT_TESTED"
        while attempts <= self.retries and time.perf_counter() < self.deadline:
            try:
                async with asyncio.timeout(self.deadline - time.perf_counter()):
                    if http_host:
                        await pace_http(http_host, self.min_interval_ms)
                    attempts += 1
                    async with asyncio.timeout(self.timeout):
                        end = min(time.perf_counter() + self.timeout, self.deadline)
                        value = await operation(attempts - 1, end)
                return {"outcome": "PASS", "attempts": attempts, "elapsed_ms": _elapsed(start)}, value
            except DestinationError as exc:
                if exc.classification != "DNS_ERROR":
                    reason, outcome = "NETWORK_POLICY", "NOT_TESTED"
                    break
                reason, outcome = "DNS_ERROR", "FAIL"
            except TimeoutError:
                if attempts:
                    outcome, reason = "FAIL", "TIMEOUT"
            except ssl.SSLCertVerificationError:
                outcome, reason = "FAIL", "CERTIFICATE_INVALID"
                break
            except ssl.SSLError:
                outcome, reason = "FAIL", "TLS_ERROR"
                break
            except OSError:
                outcome, reason = "FAIL", "CONNECTION_ERROR"
            except h11.ProtocolError:
                outcome, reason = "FAIL", "INVALID_HTTP"
                break
            except (ValueError, OverflowError):
                outcome, reason = "ERROR", "INVALID_DESTINATION"
                break
            except Exception:
                # Isolate an unexpected resolver, TLS or client library error
                # from the other probes. Cancellation must still propagate.
                outcome, reason = "ERROR", "PROBE_ERROR"
                break
            if attempts <= self.retries:
                await asyncio.sleep(max(0, min(0.1 * 2 ** attempts, self.deadline - time.perf_counter())))
        return {"outcome": outcome, "attempts": attempts, "elapsed_ms": _elapsed(start), "reason": reason}, None


def _address(addresses: list[str], index: int) -> str:
    # The policy resolver returns strings in lexical order, not network order.
    # Prefer IPv4 where present, then alternate families on bounded retries.
    v4 = [ip for ip in addresses if ":" not in ip]
    v6 = [ip for ip in addresses if ":" in ip]
    if not v4 or not v6:
        return addresses[index % len(addresses)]
    family = v6 if index % 2 else v4
    return family[(index // 2) % len(family)]


async def _connect(endpoint: _Endpoint, address: str, *, tls: bool):
    # A numeric address pins the connection to the validated DNS answer.
    # SNI and certificate verification still use the original hostname.
    ip = str(ipaddress.ip_address(address))
    if not tls:
        return await asyncio.open_connection(ip, endpoint.port)
    # The entrypoint sets SSL_CERT_FILE to the managed runtime CA bundle.
    context = await asyncio.to_thread(ssl.create_default_context)
    return await asyncio.open_connection(ip, endpoint.port, ssl=context, server_hostname=endpoint.host)


async def _handshake(endpoint: _Endpoint, address: str, *, tls: bool) -> dict:
    _, writer = await _connect(endpoint, address, tls=tls)
    try:
        if not tls:
            return {}
        session = writer.get_extra_info("ssl_object")
        return {"version": session.version(), "verified": True,
                "expires": session.getpeercert().get("notAfter")}
    finally:
        writer.close()


@dataclass
class _Reply:
    status: int
    headers: dict[str, str]
    body: bytes = b""
    complete: bool = False

    @property
    def classification(self) -> str:
        return classify_response(self.status, self.headers, self.body.decode("utf-8", "replace"))


async def _get(endpoint: _Endpoint, address: str, deadline: float, *,
               json_request: bool = False, headers: dict[str, str] | None = None) -> _Reply:
    """One bounded GET. No cookie jar, environment proxies or automatic redirects."""
    reader, writer = await _connect(endpoint, address, tls=endpoint.secure)
    try:
        conn = h11.Connection(h11.CLIENT, max_incomplete_event_size=32 * 1024)
        writer.write(conn.send(h11.Request(method="GET", target=endpoint.path, headers=[
            ("Host", endpoint.authority), ("User-Agent", "Portal-Validator/1.0"),
            ("Accept", "application/json" if json_request else "text/html,*/*;q=0.5"),
            ("Accept-Encoding", "identity"), ("Connection", "close"),
            *(headers or {}).items(),
        ])))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

        async def read_event():
            while (event := conn.next_event()) is h11.NEED_DATA:
                conn.receive_data(await reader.read(8192))
            return event

        # An informational response is not the final document.
        for _ in range(8):
            event = await read_event()
            if isinstance(event, h11.Response):
                break
            if not isinstance(event, h11.InformationalResponse):
                raise h11.RemoteProtocolError("Missing response")
        else:
            raise h11.RemoteProtocolError("Too many informational responses")
        observed = {}
        for key, value in event.headers:
            if key == b"cf-mitigated" and challenge_header({"cf-mitigated": value.decode("latin1")}):
                observed["cf-mitigated"] = "challenge"
            elif key == b"location":
                # Multiple Location fields are ambiguous. Do not choose one.
                observed["location"] = value.decode("latin1") if "location" not in observed else ""
            elif key == b"content-encoding":
                observed["content-encoding"] = value.decode("latin1")
        reply = _Reply(event.status_code, observed)
        if reply.status in REDIRECTS or observed.get("content-encoding", "identity").lower() != "identity":
            return reply
        if reply.classification == "CHALLENGE_REQUIRED":
            return reply
        # Sampling is optional for transport reachability. A stalled or
        # truncated response body must never erase a received 403/429/etc.
        try:
            async with asyncio.timeout(min(1.0, 0.8 * (deadline - time.perf_counter()))):
                while len(reply.body) < MAX_SAMPLE:
                    event = await read_event()
                    if not isinstance(event, h11.Data):
                        reply.complete = isinstance(event, h11.EndOfMessage)
                        break
                    reply.body += bytes(event.data[:MAX_SAMPLE - len(reply.body)])
        except (OSError, h11.ProtocolError):
            pass
        return reply
    finally:
        writer.close()


def _redirect(endpoint: _Endpoint, location: str, hosts: set[str]) -> _Endpoint:
    if not location or len(location) > 4096 or re.search(r"[\x00-\x20\x7f\\]", location):
        raise ValueError("Invalid redirect")
    target = _Endpoint.parse(urljoin(endpoint.url, location))
    upgrade = not endpoint.secure and target.secure and (endpoint.port, target.port) in {(80, 443), (8080, 8443)}
    if (target.host not in hosts or (endpoint.secure and not target.secure)
            or (target.port != endpoint.port and not upgrade) or target.skip_reason()):
        raise ValueError("Redirect denied")
    return target


async def _http(endpoint: _Endpoint, addresses: list[str], budget: _Budget, *,
                allow_private: bool, allowed_hosts: tuple[str, ...], max_redirects: int) -> dict:
    if reason := endpoint.skip_reason():
        return _skipped(reason)
    start = time.perf_counter()
    boundary = endpoint.host.removeprefix("www.")
    hosts = {boundary, "www." + boundary, *(normalized_host(host) for host in allowed_hosts)}
    visited = set()
    history = []
    attempts = 0
    stop = None
    # A public site's redirect cannot opt into private egress.
    private_redirect = allow_private and all(not ipaddress.ip_address(ip).is_global for ip in addresses)
    while True:
        visited.add(endpoint.url)

        async def fetch(index: int, end: float):
            # Every new redirect destination passes DNS/address policy anew.
            ips = addresses if not history else await resolve_and_validate(endpoint.host, private_redirect)
            return await _get(endpoint, _address(ips, index), end)

        row, reply = await budget.measure(fetch, http_host=endpoint.host)
        attempts += row["attempts"]
        if reply is None:
            if not history:
                return row
            stop = row["reason"]
            break
        history.append({"status": reply.status, "classification": reply.classification})
        if reply.status not in REDIRECTS or reply.classification == "CHALLENGE_REQUIRED":
            break
        if len(history) > max_redirects:
            stop = "REDIRECT_LIMIT"
            break
        try:
            endpoint = _redirect(endpoint, reply.headers.get("location", ""), hosts)
        except ValueError:
            stop = "REDIRECT_DENIED"
            break
        if endpoint.url in visited:
            stop = "REDIRECT_LOOP"
            break
    result = {"outcome": "PASS", "attempts": attempts, "elapsed_ms": _elapsed(start),
              **history[-1], "history": history}
    if stop:
        result["redirect_stop"] = stop
    return result


async def _json_probe(endpoint: _Endpoint, budget: _Budget, *, allow_private: bool = False,
                      headers: dict[str, str] | None = None) -> tuple[dict, _Reply | None]:
    async def fetch(index: int, end: float):
        ips = await resolve_and_validate(endpoint.host, allow_private)
        return await _get(endpoint, _address(ips, index), end, json_request=True, headers=headers)

    return await budget.measure(fetch, http_host=endpoint.host)


async def _service_status(url: str, budget: _Budget) -> dict:
    """Fetch an official Statuspage rollup as context, never as route evidence."""
    try:
        endpoint = _Endpoint.parse(url)
        if not endpoint.secure or endpoint.skip_reason() or urlsplit(url).query or urlsplit(url).fragment:
            return _skipped("INVALID_PROVIDER")
    except ValueError:
        return _skipped("INVALID_PROVIDER")

    row, reply = await _json_probe(endpoint, budget)
    row["source"] = "https://" + endpoint.authority
    if reply is None:
        return row
    try:
        if reply.status != 200 or not reply.complete or reply.classification != "SUCCESS":
            raise ValueError
        indicator = json.loads(reply.body)["status"]["indicator"]
        if indicator not in {"none", "minor", "major", "critical", "maintenance"}:
            raise ValueError
    except (KeyError, ValueError, TypeError, RecursionError):
        return {**row, "outcome": "ERROR", "reason": "INVALID_STATUS_RESPONSE"}
    return {**row, "indicator": indicator}


async def check_health_endpoint(
    url: str, *, headers: dict[str, str], allow_private: bool, timeout_ms: int, deadline: float,
    min_interval_ms: int = 250,
) -> dict:
    """One operator-authorized HTTPS request, never redirected or retried.

    The caller binds the URL and credentials to an approved origin. A network
    failure, denial, interstitial or ambiguous body leaves application health
    unknown. An explicit unhealthy response is distinct from a blocked check.
    """
    try:
        endpoint = _Endpoint.parse(url)
        if not endpoint.secure or endpoint.skip_reason() or urlsplit(url).fragment:
            return _skipped("INVALID_HEALTH_ENDPOINT")
    except ValueError:
        return _skipped("INVALID_HEALTH_ENDPOINT")
    forbidden = {"host", "connection", "cookie", "transfer-encoding", "upgrade", "expect", "te", "trailer",
                 "forwarded", "accept-encoding", "accept", "user-agent"}
    if any(not re.fullmatch(r"[A-Za-z0-9-]+", name) or name.lower() in forbidden
           or name.lower().startswith(("content-", "proxy-", "x-forwarded-"))
           or not re.fullmatch(r"[\x20-\x7e]+", value) for name, value in headers.items()):
        return _skipped("INVALID_HEALTH_HEADERS")
    budget = _Budget(max(1, min(timeout_ms, 60000)) / 1000, deadline, 0, min_interval_ms)
    row, reply = await _json_probe(endpoint, budget, allow_private=allow_private, headers=headers)
    if reply is None:
        return {**row, "outcome": "NOT_TESTED"}
    classification = reply.classification
    row.update(status=reply.status, outcome="NOT_TESTED", reason=classification)
    if classification == "SERVER_ERROR":
        row["outcome"] = "FAIL"
    elif reply.status == 200 and classification == "SUCCESS":
        try:
            value = json.loads(reply.body)["status"] if reply.complete else None
        except (KeyError, ValueError, TypeError, RecursionError):
            value = None
        status = value.strip().lower() if isinstance(value, str) else ""
        if status in {"ok", "up", "healthy"}:
            row.update(outcome="PASS", reason="HEALTHY")
        elif status in {"down", "unhealthy", "error"}:
            row.update(outcome="FAIL", reason="UNHEALTHY")
        else:
            row["reason"] = "UNRECOGNIZED_HEALTH_RESPONSE"
    elif classification == "SUCCESS":
        row["reason"] = "UNRECOGNIZED_HEALTH_RESPONSE"
    return row


async def run_probes(
    target: str, *, allow_private: bool = False, timeout_ms: int = 5000, retries: int = 1,
    min_interval_ms: int = 250, max_redirects: int = 5, check_status: bool = True,
    allowed_hosts: tuple[str, ...] = (), deadline: float | None = None, status_url: str | None = None,
    progress: dict | None = None,
) -> dict:
    """Check an origin without requiring successful application or browser access.

    PASS on HTTP means a response was observed. The status and classification
    describe that response. Publish completed checks before waiting for slower
    siblings so explicit cancellation preserves prior evidence.
    """
    evidence = {}

    def record(name: str, row: dict) -> None:
        evidence[name] = row
        if progress is not None:
            progress[name] = row

    try:
        endpoint = _Endpoint.parse(target)
    except ValueError:
        for key in ("dns", "tcp", "tls", "http", "service_status"):
            record(key, _skipped("INVALID_DESTINATION"))
        return evidence
    timeout = max(1, min(timeout_ms, 60000)) / 1000
    retries = max(0, min(retries, 3))
    cutoff = time.perf_counter() + 3 * timeout * (1 + retries)
    budget = _Budget(timeout, min(deadline, cutoff) if deadline is not None else cutoff, retries, min_interval_ms)

    async def origin_checks() -> None:
        dns, ips = await budget.measure(lambda *_: resolve_and_validate(endpoint.host, allow_private))
        if not ips:
            record("dns", dns)
            for name in ("tcp", "tls", "http"):
                record(name, _skipped("DNS_UNAVAILABLE"))
            return
        dns["address_count"] = len(ips)
        record("dns", dns)

        async def handshake(tls: bool) -> None:
            if tls and not endpoint.secure:
                record("tls", _skipped("PLAIN_HTTP"))
                return
            row, details = await budget.measure(lambda index, _: _handshake(endpoint, _address(ips, index), tls=tls))
            record("tls" if tls else "tcp", {**row, **(details or {})})

        async def http_check() -> None:
            record("http", await _http(
                endpoint, ips, budget, allow_private=allow_private, allowed_hosts=allowed_hosts,
                max_redirects=max(0, min(max_redirects, 20)),
            ))

        await asyncio.gather(handshake(False), handshake(True), http_check())

    async def status_check() -> None:
        source = status_url if status_url is not None else OFFICIAL_STATUS.get(endpoint.host)
        if not check_status or not source:
            record("service_status", _skipped("NO_PROVIDER" if check_status else "DISABLED"))
            return
        record("service_status", await _service_status(source, budget))

    await asyncio.gather(origin_checks(), status_check())
    return evidence
