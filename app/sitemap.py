"""Optional, bounded discovery from a site's public XML sitemap."""

from __future__ import annotations

import asyncio
import gzip
import http.client
import io
import socket
import ssl
import time
import xml.etree.ElementTree as ET
import zlib
from collections import deque
from collections.abc import Awaitable, Callable
from urllib.parse import quote, urljoin, urlsplit

from app.discovery import normalize_route_url, unsafe_discovery_url
from app.navigation import origin_for_url
from app.security import validate_http_url


MAX_SITEMAPS = 32
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
MAX_LOCATIONS = 50_000


def _read_document(url: str, address: str, timeout: float) -> bytes:
    """GET only, no redirects, no session cookies or validator credentials.

    Connect directly to the address approved by the scan's resolver. Retain
    the original hostname for both the Host header and TLS verification.
    """
    scheme, host, port = origin_for_url(url)
    host = host.encode("idna").decode("ascii")
    parsed = urlsplit(url)
    path = quote(parsed.path, safe="/%:@-._~!$&'()*+,;=")
    if parsed.query:
        path += "?" + parsed.query
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.sock = socket.create_connection((address, port), timeout=timeout)
        if scheme == "https":
            connection.sock = ssl.create_default_context().wrap_socket(connection.sock, server_hostname=host)
        connection.auto_open = False
        authority = f"[{host}]" if ":" in host else host
        if port != (443 if scheme == "https" else 80):
            authority += f":{port}"
        connection.request("GET", path, headers={"Host": authority, "Accept": "application/xml, text/xml"})
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError(f"HTTP_{response.status}")
            raw = response.read(MAX_DOCUMENT_BYTES + 1)
    finally:
        connection.close()
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ValueError("SIZE_LIMIT")
    if raw.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as compressed:
            raw = compressed.read(MAX_DOCUMENT_BYTES + 1)
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise ValueError("SIZE_LIMIT")
    return raw


def _locations(raw: bytes) -> tuple[bool, list[str]]:
    # Sitemap XML is UTF-8. Reject DTDs before parsing untrusted input, and
    # read only direct loc children (never image/video extension URLs).
    text = raw.decode("utf-8-sig")
    if "<!DOCTYPE" in text or "\x00" in text:
        raise ValueError("INVALID_XML")
    root = ET.fromstring(text)
    namespace, _, kind = root.tag.rpartition("}")
    if kind not in {"sitemapindex", "urlset"}:
        raise ValueError("INVALID_XML")
    prefix = namespace + "}" if namespace else ""
    entry = "sitemap" if kind == "sitemapindex" else "url"
    return kind == "sitemapindex", [
        (loc.text or "").strip() for loc in root.iterfind(f"{prefix}{entry}/{prefix}loc")
    ]


async def discover_sitemap(
    landing_url: str,
    *,
    resolve: Callable[[str], Awaitable[list[str]]],
    deadline: float,
    cancel_event: asyncio.Event | None = None,
) -> tuple[list[str], dict]:
    """Read same-origin indexes. Page locations still go through the crawl queue."""
    origin = origin_for_url(landing_url)
    initial = urljoin(landing_url, "/sitemap.xml")
    pending = deque([initial])
    scheduled = {initial}
    urls: dict[str, None] = {}
    processed = 0
    problems: set[str] = set()
    while pending:
        if cancel_event and cancel_event.is_set():
            problems.add("CANCELLED")
            break
        if time.perf_counter() >= deadline:
            problems.add("TIMEOUT")
            break
        current = pending.popleft()
        try:
            host, _ = validate_http_url(current)
            async with asyncio.timeout_at(deadline):
                addresses = await resolve(host)
                raw = await asyncio.to_thread(
                    _read_document, current, addresses[0], max(0.01, deadline - time.perf_counter()),
                )
                index, locations = await asyncio.to_thread(_locations, raw)
        except TimeoutError:
            problems.add("TIMEOUT")
            break
        except (OSError, ValueError, EOFError, http.client.HTTPException, ET.ParseError, zlib.error) as exc:
            # Never expose parser details, remote response text or URL parameters.
            code = str(exc)
            problems.add(code if code in {"INVALID_XML", "SIZE_LIMIT"} or (
                code.startswith("HTTP_") and code[5:].isdigit()
            ) else "UNAVAILABLE")
            continue
        processed += 1
        for location in locations:
            if not location or len(location) > 4096 or "\\" in location:
                problems.add("INVALID_LOCATION")
                continue
            url = normalize_route_url(location, base_url=current, query_policy="preserve")
            if not url:
                problems.add("INVALID_LOCATION")
                continue
            if index:
                if url in scheduled:
                    continue
                if len(scheduled) >= MAX_SITEMAPS:
                    problems.add("INDEX_LIMIT")
                    break
                if (origin_for_url(url) != origin or unsafe_discovery_url(url)
                        or not urlsplit(url).path.lower().endswith((".xml", ".xml.gz"))):
                    problems.add("INDEX_OUT_OF_SCOPE")
                    continue
                pending.append(url)
                scheduled.add(url)
            elif len(urls) >= MAX_LOCATIONS and url not in urls:
                problems.add("URL_LIMIT")
                pending.clear()
                break
            else:
                urls[url] = None
    return list(urls), {
        "status": "UNAVAILABLE" if not processed else "PARTIAL" if problems else "PROCESSED",
        "documents_processed": processed,
        "urls_discovered": len(urls),
        "reasons": sorted(problems),
    }
