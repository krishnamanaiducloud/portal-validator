"""Operator-owned, exact-origin monitoring profiles. No request-supplied secret references."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from app.security import validate_http_url


def https_origin(url: str) -> tuple[str, int]:
    host, port = validate_http_url(url)
    if urlsplit(url).scheme != "https":
        raise ValueError("Monitoring requires verified HTTPS")
    return host, port or 443


@dataclass(frozen=True)
class MonitoringProfile:
    origin: tuple[str, int]
    headers: dict[str, str] = field(repr=False)
    health_url: str | None = None
    status_url: str | None = None
    readiness_selector: str | None = None

    def matches(self, url: str) -> bool:
        return urlsplit(url).scheme == "https" and https_origin(url) == self.origin


def load_monitoring_profile(name: str, target: str) -> MonitoringProfile:
    """Read one mounted trust decision. Invalid or incomplete entries fail closed."""
    profiles = json.loads(Path(os.environ["MONITORING_PROFILES_FILE"]).read_text(encoding="utf-8"))
    if not isinstance(profiles, dict) or not isinstance(item := profiles.get(name), dict):
        raise ValueError("Unknown profile")
    if item.keys() - {"origin", "header_env", "health_path", "status_url", "readiness_selector"}:
        raise ValueError("Unknown monitoring setting")
    origin = item["origin"]
    if not isinstance(origin, str) or urlsplit(origin).path not in {"", "/"} or "?" in origin or "#" in origin:
        raise ValueError("An exact origin is required")
    if https_origin(origin) != https_origin(target):
        raise ValueError("Target outside monitoring origin")
    references = item.get("header_env", {})
    if not isinstance(references, dict) or len(references) > 8:
        raise ValueError("Invalid header configuration")
    headers = {}
    for header, variable in references.items():
        if not re.fullmatch(r"CF-Access-Client-(?:Id|Secret)|Authorization|X-[A-Za-z0-9-]{1,64}", header, re.I):
            raise ValueError("Invalid monitoring header")
        if (header.lower().startswith(("x-forwarded-", "x-original-", "x-rewrite-", "x-http-method"))
                or header.lower() in headers or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,127}", variable)):
            raise ValueError("Invalid header reference")
        value = os.environ[variable]
        if not re.fullmatch(r"[\x20-\x7e]{8,4096}", value) or not value.strip():
            raise ValueError("Invalid secret")
        headers[header.lower()] = value
    health_path = item.get("health_path")
    if health_path is not None and (
        not isinstance(health_path, str) or not re.fullmatch(r"/[A-Za-z0-9_.~/-]{0,1023}", health_path)
        or "//" in health_path or ".." in health_path.split("/")
    ):
        raise ValueError("Invalid monitoring path")
    status_url = item.get("status_url")
    if status_url is not None:
        https_origin(status_url)
        if urlsplit(status_url).path != "/api/v2/status.json" or "?" in status_url or "#" in status_url:
            raise ValueError("Invalid Statuspage URL")
    selector = item.get("readiness_selector")
    if selector is not None and (not isinstance(selector, str) or not 1 <= len(selector.strip()) <= 512):
        raise ValueError("Invalid readiness selector")
    return MonitoringProfile(
        https_origin(origin), headers, origin.rstrip("/") + health_path if health_path else None,
        status_url, selector,
    )
