"""Standard Playwright browsers and response inspection without Chromium CDP."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import suppress
from urllib.parse import urljoin
from weakref import WeakSet

from playwright.async_api import Error as PlaywrightError, Page, Route

from app.browser_adapters import (
    BROWSER_ENGINES, BROWSER_PRODUCTS, BrowserEngine, BrowserNotAvailable, BrowserProduct,
    discover_browsers, engine_for_product, launch_browser,
)

from app.navigation import origin_for_url
from app.network import request_identity
from app.security import DestinationError


__all__ = [
    "BROWSER_ENGINES", "BROWSER_PRODUCTS", "BrowserEngine", "BrowserNotAvailable", "BrowserProduct",
    "discover_browsers", "engine_for_product", "launch_browser", "PortableRedirectGuard",
]


class PortableRedirectGuard:
    """Check each response before Firefox or WebKit can follow Location.

    Native redirects bypass subsequent context.route callbacks. Never fulfill a
    3xx or retry an intercepted request. A validated document redirect starts
    a new navigation at its actual destination, with normal browser credentials
    and URL semantics. Only same-origin GET/HEAD resources may be forwarded
    in place. Fail closed on POST replay, unsolicited document redirects, and
    ambiguous responses. Chromium uses the native CDP response guard instead.
    """

    def __init__(
        self, *, validate_destination: Callable[[str, str, dict], Awaitable[None]],
        on_policy_error: Callable[[DestinationError, dict], None],
        max_redirects: int, timeout_ms: int, engine: BrowserEngine,
    ):
        self.engine = engine
        self.validate_destination = validate_destination
        self.on_policy_error = on_policy_error
        self.max_redirects = max_redirects
        self.timeout_ms = timeout_ms
        self.redirected_requests: WeakSet = WeakSet()
        self._navigating: set[Page] = set()
        self._pending: dict[Page, str] = {}

    async def goto(self, page: Page, url: str, timeout_ms: int):
        """Consume only the redirect belonging to this guarded GET operation."""
        self._navigating.add(page)
        try:
            async with asyncio.timeout(timeout_ms / 1000):
                for _ in range(self.max_redirects + 1):
                    try:
                        return await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    except PlaywrightError:
                        if page not in self._pending:
                            raise
                        url = self._pending.pop(page)
                raise DestinationError("NAVIGATION_ERROR", "Maximum redirect count exceeded")
        finally:
            self._pending.pop(page, None)
            self._navigating.discard(page)

    async def dispatch(self, route: Route, *, headers: dict | None, primary: bool) -> None:
        request = route.request
        source = request.url
        method = request.method.upper()
        document = request.is_navigation_request()
        metadata = {
            "url": source, "method": method, "resource_type": request.resource_type,
            "document_navigation": document, "main_document": primary,
            "response_status": None,
        }
        try:
            async with asyncio.timeout(self.timeout_ms / 1000):
                # Preserve the browser's credential mode. Without an explicit
                # Cookie, route.fetch can attach a cookie that fetch() omitted.
                outgoing = dict(headers if headers is not None else request.headers)
                cookie = await request.header_value("cookie")
                if (self.engine == "webkit" and primary and method == "GET"
                        and request.frame.page in self._navigating
                        and (request.frame.page.url == "about:blank"
                             or origin_for_url(request.frame.page.url) == origin_for_url(source))):
                    # WebKit exposes no Cookie header at interception time.
                    # For these explicit top-level navigations only, allow
                    # context.request to use its domain/path/secure cookie jar.
                    outgoing.pop("cookie", None)
                else:
                    outgoing["cookie"] = cookie or ""
                for hop in range(self.max_redirects + 1):
                    response = await route.fetch(
                        url=source, headers=outgoing, max_redirects=0, max_retries=0,
                        timeout=self.timeout_ms,
                    )
                    try:
                        if not 300 <= response.status < 400:
                            await route.fulfill(response=response)
                            return
                        metadata["response_status"] = response.status
                        locations = [
                            item["value"] for item in response.headers_array
                            if item["name"].lower() == "location"
                        ]
                        if (response.status not in {301, 302, 303, 307, 308} or len(locations) != 1
                                or not locations[0].strip() or "\\" in locations[0]):
                            raise DestinationError("NAVIGATION_ERROR", "Unsupported or ambiguous redirect response")
                        if hop >= self.max_redirects:
                            raise DestinationError("NAVIGATION_ERROR", "Maximum redirect count exceeded")
                        destination = urljoin(source, locations[0])
                        if method not in {"GET", "HEAD"}:
                            raise DestinationError("NAVIGATION_ERROR", "Redirected request would require replay")
                        await self.validate_destination(destination, source, metadata)
                        if document:
                            owner = request.frame.page
                            if owner not in self._navigating or request.frame != owner.main_frame:
                                raise DestinationError("NAVIGATION_ERROR", "Unsolicited document redirect blocked")
                            self._pending[owner] = destination
                            self.redirected_requests.add(request_identity(request))
                            await route.abort("aborted")
                            return
                        if origin_for_url(destination) != origin_for_url(source):
                            raise DestinationError("NETWORK_ERROR", "Cross-origin resource redirect blocked")
                        # Never replay a cookie beyond the browser-chosen path.
                        outgoing["cookie"] = ""
                        source = destination
                    finally:
                        with suppress(PlaywrightError):
                            await response.dispose()
        except Exception as exc:
            error = exc
            if not isinstance(exc, DestinationError):
                # Do not expose driver diagnostics. They include request URLs,
                # headers and possibly authentication values.
                metadata["transfer_error"] = True
                detail = str(exc).lower()
                classification = (
                    "TIMEOUT" if isinstance(exc, TimeoutError) or "timeout" in detail else
                    "TLS_ERROR" if any(word in detail for word in ("certificate", "tls", "ssl")) else
                    "NETWORK_ERROR"
                )
                error = DestinationError(classification, "Guarded browser transfer could not be completed")
            self.on_policy_error(error, metadata)
            with suppress(PlaywrightError):
                await route.abort("failed" if metadata.get("transfer_error") else "blockedbyclient")
