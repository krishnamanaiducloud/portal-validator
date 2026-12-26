from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
from contextlib import contextmanager
from contextvars import ContextVar
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


DEFAULT_ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})
_SCAN_SECRETS: ContextVar[tuple[str, ...]] = ContextVar("_SCAN_SECRETS", default=())


@contextmanager
def redact_scan_secrets(values):
    """Also redact credential values reflected by an application in DOM or logs."""
    token = _SCAN_SECRETS.set(tuple(sorted({value for value in values if value}, key=len, reverse=True)))
    try:
        yield
    finally:
        _SCAN_SECRETS.reset(token)


def redact_reflections(value):
    if not _SCAN_SECRETS.get():
        return value
    if isinstance(value, str):
        for secret in _SCAN_SECRETS.get():
            value = value.replace(secret, "[REDACTED]")
    elif isinstance(value, dict):
        return {redact_reflections(k): redact_reflections(v) for k, v in value.items()}
    elif isinstance(value, list):
        return [redact_reflections(v) for v in value]
    return value


def configured_allowed_ports(extra: str | None) -> frozenset[int]:
    """Default web ports plus an operator's comma-separated list (internal portals on 3000, 8000, ...)."""
    ports = set(DEFAULT_ALLOWED_PORTS)
    for item in (extra or "").split(","):
        item = item.strip()
        if not item:
            continue
        if not item.isdigit() or not 1 <= int(item) <= 65535:
            raise ValueError(f"ADDITIONAL_ALLOWED_PORTS contains an invalid port: {item!r}")
        ports.add(int(item))
    return frozenset(ports)


ALLOWED_PORTS = configured_allowed_ports(os.getenv("ADDITIONAL_ALLOWED_PORTS"))

# Second-level labels under which a two-letter country code is a public
# suffix (example.co.uk): never treat "co.uk" as one organisation's site.
_SHARED_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "ltd", "ne", "net", "or", "org", "plc", "sch"})


def site_domain(host: str) -> str:
    """The scanned site's own domain: www.edx.org -> edx.org, portal.corp.example.com -> corp.example.com.

    Conservative by design: it drops at most one leading label and never
    returns a shared suffix such as co.uk, so the result is never wider than
    one organisation's domain.
    """
    host = normalized_host(host)
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) >= 3:
        remainder = labels[1:]
        shared = len(remainder) == 2 and len(remainder[1]) == 2 and remainder[0] in _SHARED_SECOND_LEVEL
        if not shared:
            labels = remainder
    return ".".join(labels)


def same_site_host(host: str, root_host: str) -> bool:
    """A host on the scanned site's own domain, such as its image or asset CDN."""
    candidate, site = normalized_host(host), site_domain(root_host)
    try:
        ipaddress.ip_address(site)
        return candidate == site
    except ValueError:
        pass
    return "." in site and (candidate == site or candidate.endswith("." + site))
SENSITIVE_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "cf-access-client-id",
    "cf-access-client-secret",
    "cf-access-jwt-assertion",
    "x-monitor-token",
})
SENSITIVE_KEYS = frozenset({
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "code",
    "authorization_code",
    "client_secret",
    "api_key",
    "apikey",
    "key",
    "password",
    "passwd",
    "secret",
    "assertion",
    "samlresponse",
    "samlrequest",
    "session",
    "session_id",
    "code_verifier",
    "code_challenge",
    "state",
    "storage_state",
    "localstorage",
    "sessionstorage",
    "__cf_chl_rt_tk",
    "__cf_chl_tk",
    "challenge_token",
    "captcha_token",
    "relaystate",
    "signature",
    "sig",
    "x_amz_signature",
    "x_amz_credential",
    "x_amz_security_token",
    "x_goog_signature",
    "x_goog_credential",
    "cf_clearance",
    "__cf_bm",
    "cf_turnstile_response",
    "g_recaptcha_response",
})
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,})?\b")
AUTH_VALUE_RE = re.compile(r"(?i)\b(Basic|Bearer)\s+[A-Za-z0-9._~+/=-]+")
HEADER_LINE_RE = re.compile(
    r"(?i)\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key|"
    r"X-Auth-Token|X-CSRF-Token|X-XSRF-Token|CF-Access-Client-(?:Id|Secret)|"
    r"CF-Access-Jwt-Assertion|X-Monitor-Token)\s*[:=]\s*[^\r\n]+"
)
SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(token|access_token|refresh_token|id_token|code|authorization_code|"
    r"client_secret|api_key|apikey|password|passwd|secret|assertion|SAMLResponse|"
    r"SAMLRequest|session|session_id|code_verifier|code_challenge|state|"
    r"__cf_chl_\w+|cf_clearance|__cf_bm|cf-turnstile-response|g-recaptcha-response|challenge_token|captcha_token)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^,;\s&}\]]+)"
)
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----.*?"
    r"-----END (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
    re.DOTALL,
)
METADATA_ADDRESSES = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
})


@dataclass(frozen=True)
class DestinationError(ValueError):
    classification: str
    public_message: str

    def __str__(self) -> str:
        return self.public_message


def normalized_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def is_sensitive_key(key: object) -> bool:
    normalized = str(key).strip().lower().replace("-", "_")
    return normalized.startswith("__cf_chl_") or normalized in SENSITIVE_KEYS or normalized in {
        header.replace("-", "_") for header in SENSITIVE_HEADERS
    }


def sanitize_url(value: str, *, include_path: bool = True) -> str:
    try:
        parsed = urlparse(value)
    except (TypeError, ValueError):
        return "[REDACTED_URL]"
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return "[REDACTED_URL]"
    host = normalized_host(parsed.hostname)
    display_host = f"[{host}]" if ":" in host else host
    try:
        port = parsed.port
    except ValueError:
        return "[REDACTED_URL]"
    netloc = f"{display_host}:{port}" if port is not None else display_host
    query = urlencode([
        (key, "[REDACTED]" if is_sensitive_key(key) else item_value)
        for key, item_value in parse_qsl(parsed.query, keep_blank_values=True)
    ], doseq=True)
    fragment = ""
    if include_path and parsed.fragment.startswith(("/", "!/")):
        fragment_path, separator, fragment_query = parsed.fragment.partition("?")
        sanitized_fragment_query = urlencode([
            (key, "[REDACTED]" if is_sensitive_key(key) else item_value)
            for key, item_value in parse_qsl(fragment_query, keep_blank_values=True)
        ], doseq=True)
        fragment = fragment_path
        if separator and sanitized_fragment_query:
            fragment = f"{fragment}?{sanitized_fragment_query}"
        fragment = JWT_RE.sub("[REDACTED_JWT]", fragment)[:2048]
    return urlunparse((
        parsed.scheme.lower(),
        netloc,
        JWT_RE.sub("[REDACTED_JWT]", parsed.path) if include_path else "",
        "",
        query,
        fragment,
    ))


def sanitize_text(value: object, *, limit: int = 4000) -> str:
    text = redact_reflections(str(value))
    text = PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = URL_RE.sub(lambda match: sanitize_url(match.group(0)), text)
    text = HEADER_LINE_RE.sub(lambda match: f"{match.group(1)}: [REDACTED]", text)
    text = AUTH_VALUE_RE.sub(lambda match: f"{match.group(1)} [REDACTED]", text)
    text = JWT_RE.sub("[REDACTED_JWT]", text)
    text = SENSITIVE_ASSIGNMENT_RE.sub(
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]",
        text,
    )
    return text[:limit]


def sanitize_data(value: Any, *, key: object | None = None) -> Any:
    if key is not None and is_sensitive_key(key):
        return "[REDACTED]"
    if isinstance(value, Mapping):
        return {str(item_key): sanitize_data(item_value, key=item_key) for item_key, item_value in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [sanitize_data(item) for item in value]
    if isinstance(value, bytes):
        return "[REDACTED_BYTES]"
    if isinstance(value, str):
        return sanitize_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitize_text(value)


def sanitized_exception(exc: BaseException) -> str:
    first_line = str(exc).splitlines()[0] if str(exc) else exc.__class__.__name__
    return sanitize_text(first_line, limit=1000)


def validate_http_url(value: str) -> tuple[str, int | None]:
    if re.search(r"[\x00-\x20\x7f\\]", value):
        raise DestinationError("NAVIGATION_ERROR", "Destination contains invalid characters")
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError as exc:
        raise DestinationError("NAVIGATION_ERROR", "URL contains an invalid port") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise DestinationError("NAVIGATION_ERROR", "Destination must be an HTTP or HTTPS URL")
    if parsed.username is not None or parsed.password is not None:
        raise DestinationError("NAVIGATION_ERROR", "Destination URLs must not contain embedded credentials")
    if "%" in parsed.hostname or not normalized_host(parsed.hostname):
        raise DestinationError("NAVIGATION_ERROR", "Destination contains an invalid hostname")
    if port is not None and port not in ALLOWED_PORTS:
        raise DestinationError("NAVIGATION_ERROR", "Destination port is not allowed")
    return normalized_host(parsed.hostname), port


def validate_resolved_addresses(addresses: set[str], allow_private: bool) -> list[str]:
    validated: list[str] = []
    for raw_ip in sorted(addresses):
        ip = ipaddress.ip_address(raw_ip.split("%", 1)[0])
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            elif ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96"):
                raise DestinationError("NETWORK_ERROR", "IPv6 transition destinations are blocked")
        if ip in METADATA_ADDRESSES:
            raise DestinationError("NETWORK_ERROR", "Cloud metadata destinations are blocked")
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise DestinationError("NETWORK_ERROR", "Destination address is blocked by network policy")
        if not ip.is_global and not allow_private:
            raise DestinationError("NETWORK_ERROR", "Private-network destination requires explicit approval")
        validated.append(str(ip))
    if not validated:
        raise DestinationError("DNS_ERROR", "Destination host resolved to no addresses")
    return validated


async def resolve_and_validate(host: str, allow_private: bool) -> list[str]:
    try:
        infos = await asyncio.to_thread(
            socket.getaddrinfo,
            host,
            None,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise DestinationError("DNS_ERROR", "Destination hostname could not be resolved") from exc
    return validate_resolved_addresses({info[4][0] for info in infos}, allow_private)
