"""Network and control policy for a single interactive, local journey."""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import suppress
import re
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from playwright.async_api import Error as PlaywrightError

from app.browser_engines import PortableRedirectGuard
from app.discovery import dangerous_control_label, unsafe_discovery_url
from app.navigation import origin_for_url
from app.navigation_guard import RedirectResponseGuard
from app.network import SAFE_HTTP_METHODS, request_identity
from app.probes import REDIRECTS, pace_http
from app.response_classification import classify_response
from app.security import DestinationError, JWT_RE, is_sensitive_key, validate_http_url


RESTRICTED = {"AUTHENTICATION_REQUIRED", "FORBIDDEN", "CHALLENGE_REQUIRED", "RATE_LIMITED"}
ERROR_RESPONSES = {"NOT_FOUND", "CLIENT_ERROR", "SERVER_ERROR"}


def safe_url(url: str, *, automated: bool = True):
    """Check before both initial dispatch and each Location, including encoded actions."""
    validate_http_url(url)
    parsed = urlsplit(url)
    if len(url) > 4096 or unsafe_discovery_url(url):
        raise DestinationError("POLICY_BLOCKED", "Action URL denied")
    path = unquote(unquote(parsed.path + "/" + parsed.fragment.partition("?")[0]))
    queries = [pair for q in (parsed.query, parsed.fragment.partition("?")[2])
               for pair in parse_qsl(q, keep_blank_values=True)]
    for key, value in queries:
        if key.lower() in {"action", "operation", "cmd", "command", "do", "method", "task"}:
            path += "/" + unquote(value)
    if re.search(r"(?:^|[/._-])(?:buy|pay|purchase|checkout|delete|remove|logout|submit|"
                 r"transfer|approve|cancel|unsubscribe|destroy|reset|deploy|reboot|save|send)(?:$|[/._-])", path, re.I):
        raise DestinationError("POLICY_BLOCKED", "Action URL denied")
    if automated and (JWT_RE.search(url) or any(is_sensitive_key(k) for k, _ in queries)):
        raise DestinationError("POLICY_BLOCKED", "Credential-bearing URL denied")
    return origin_for_url(url)


async def check_control(handle, *, fill: bool, origin):
    """Check the exact element handle acted on, never re-resolve an unchecked replacement."""
    meta = await handle.evaluate("""e => {
        const a = e.closest('button, a, input, textarea, [role=button], [role=tab], [role=link], summary') || e;
        return {tag:a.tagName, role:a.getAttribute('role'), type:a.type || '',
            label:[a.id,a.name,a.innerText,a.title,a.getAttribute('aria-label'),a.autocomplete,
                a.placeholder,...Array.from(a.labels||[], l=>l.textContent)].filter(Boolean).join(' ').slice(0,2048),
            href:a.href||'', download:a.hasAttribute('download'),
            form:a.form ? {method:a.getAttribute('formmethod')||a.form.method,
                           url:a.getAttribute('formaction') ? a.formAction : a.form.action} : null};
    }""")
    if dangerous_control_label(meta["label"]) or re.search(
        r"passw|secret|token|captcha|one[-_ ]?time|\botp\b|credit[-_ ]?card|cc[-_ ]|cvc|cvv|"
        r"transfer|unsubscribe|place order|payment|sign in|log in|login", meta["label"], re.I,
    ):
        raise DestinationError("POLICY_BLOCKED", "Sensitive or transactional control denied")
    if fill:
        allowed = meta["tag"] in {"INPUT", "TEXTAREA"} and meta["type"] in {"text", "search", "textarea"}
    else:
        allowed = (
            meta["tag"] in {"A", "BUTTON", "SUMMARY"} or meta["role"] in {"tab", "button", "link"}
        ) and not meta["download"] and meta["type"] != "reset"
        if meta["href"] and safe_url(meta["href"]) != origin:
            allowed = False
        if meta["type"] == "submit" and meta["form"]:
            allowed = (allowed and meta["form"]["method"].lower() == "get"
                       and safe_url(meta["form"]["url"]) == origin)
    if not allowed:
        raise DestinationError("POLICY_BLOCKED", "Control type or destination denied")


class JourneyNetwork:
    def __init__(self, config, egress, profile):
        self.config, self.egress, self.profile = config, egress, profile
        self.origin = origin_for_url(config.target)
        self.resources = {origin_for_url(u) for u in config.resource_origins}
        self.identity = {origin_for_url(u) for u in config.login_endpoints}
        self.login = False
        self.dispatched = self.redirects = 0
        self.denied = Counter()
        self.responses = defaultdict(Counter)
        self.classifications = defaultdict(Counter)
        self.transfers = Counter()
        self.pending = set()
        self.document = None
        self.blocked_navigation = None
        self.guard = None
        self.page = None
        self.js = Counter()

    def report(self):
        return {
            "request_budget_used": self.dispatched, "redirects_observed": self.redirects,
            "blocked": dict(self.denied), "pending": len(self.pending),
            "failed_transfers": dict(self.transfers), "javascript": dict(self.js),
            "http_status": {kind: dict(counts) for kind, counts in self.responses.items()},
            "classifications": {kind: dict(counts) for kind, counts in self.classifications.items()},
        }

    def _response(self, response):
        request = response.request
        kind = {"fetch": "api", "xhr": "api", "document": "document"}.get(request.resource_type, "resource")
        category = classify_response(response.status, response.headers)
        self.responses[kind][str(response.status)] += 1
        self.classifications[kind][category] += 1
        if kind == "document":
            with suppress(PlaywrightError):
                if response.frame == self.page.main_frame:
                    self.document = {"status": response.status, "classification": category}

    def _failed(self, request):
        key = request_identity(request)
        self.pending.discard(key)
        if isinstance(self.guard, PortableRedirectGuard) and key in self.guard.redirected_requests:
            return
        self.transfers[request.resource_type] += 1

    async def approve(self, url, *, document=False, automated=False):
        origin = safe_url(url, automated=automated)
        if origin != self.origin and not (
            self.login and origin in self.identity or not document and origin in self.resources
        ):
            raise DestinationError("POLICY_BLOCKED", "Origin not in this journey")
        if self.dispatched >= self.config.max_requests:
            raise DestinationError("POLICY_BLOCKED", "Request budget reached")
        self.dispatched += 1
        await self.egress.approve(url)
        await pace_http(origin[1], self.config.min_request_interval_ms)

    async def _redirect(self, destination, source, metadata):
        self.redirects += 1
        if self.redirects > self.config.max_redirects:
            raise DestinationError("POLICY_BLOCKED", "Redirect budget reached")
        if origin_for_url(source) != origin_for_url(destination) and (
            self.profile or metadata["method"] not in SAFE_HTTP_METHODS
        ):
            raise DestinationError("POLICY_BLOCKED", "Credential redirect denied")
        if metadata["method"] == "POST" and metadata["response_status"] not in {301, 302, 303}:
            raise DestinationError("POLICY_BLOCKED", "POST replay denied")
        if isinstance(self.guard, PortableRedirectGuard) and metadata["main_document"]:
            # The next GET is routed separately by the portable guard.
            safe_url(destination, automated=False)
            return
        await self.approve(destination, document=metadata["document_navigation"])

    def _denied(self, error, metadata):
        self.denied[error.classification] += 1
        if metadata["main_document"]:
            self.blocked_navigation = error.classification

    async def _route(self, route):
        request = route.request
        document = request.is_navigation_request()
        try:
            if request.frame.page != self.page:
                raise DestinationError("POLICY_BLOCKED", "Secondary window denied")
            if request.method not in SAFE_HTTP_METHODS:
                # Only a directly assisted sign-in may POST, never an automated
                # control. No payload, headers or session state enter the report.
                if not (self.login and request.method == "POST"
                        and request.url in self.config.login_endpoints
                        and request.frame == self.page.main_frame
                        and origin_for_url(request.frame.url) == origin_for_url(request.url)):
                    raise DestinationError("POLICY_BLOCKED", "Write denied")
            await self.approve(request.url, document=document)
            headers = None
            if self.profile and self.profile.matches(request.url):
                headers = {**request.headers, **self.profile.headers}
            if isinstance(self.guard, PortableRedirectGuard):
                await self.guard.dispatch(route, headers=headers, primary=document and request.frame == self.page.main_frame)
            else:
                await route.continue_(headers=headers)
        except (ValueError, TimeoutError, PlaywrightError, OSError) as exc:
            reason = exc.classification if isinstance(exc, DestinationError) else "NETWORK_ERROR"
            self.denied[reason] += 1
            if document:
                self.blocked_navigation = reason
            with suppress(PlaywrightError):
                await route.abort("blockedbyclient")

    async def install(self, browser, context, page):
        self.page = page
        callbacks = dict(validate_destination=self._redirect, on_policy_error=self._denied)
        if self.config.browser in ("firefox", "webkit"):
            self.guard = PortableRedirectGuard(
                engine=self.config.browser, max_redirects=self.config.max_redirects,
                timeout_ms=self.config.step_timeout_ms, **callbacks,
            )
        else:
            self.guard = await RedirectResponseGuard.install_browser(
                browser, validation_timeout_ms=self.config.step_timeout_ms, **callbacks,
            )
            await self.guard.bind_primary_page(context, page)

        async def stop_socket(ws):
            self.denied["WEBSOCKET"] += 1
            await ws.close()

        await context.route_web_socket("**/*", stop_socket)
        await context.route("**/*", self._route)
        context.on("request", lambda req: self.pending.add(request_identity(req)))
        context.on("requestfinished", lambda req: self.pending.discard(request_identity(req)))
        context.on("requestfailed", self._failed)
        context.on("response", self._response)
        page.on("pageerror", lambda _: self.js.update(["uncaught"]))
        page.on("console", lambda msg: self.js.update([msg.type]) if msg.type in {"error", "warning"} else None)

    async def goto(self, url):
        if safe_url(url) != self.origin:
            raise DestinationError("POLICY_BLOCKED", "Unexpected destination")
        self.document = None
        if isinstance(self.guard, PortableRedirectGuard):
            return await self.guard.goto(self.page, url, self.config.step_timeout_ms)
        return await self.page.goto(url, wait_until="domcontentloaded", timeout=self.config.step_timeout_ms)

    async def links(self):
        """HEAD only. Never contact an unchecked URL or follow a redirect automatically."""
        urls = await self.page.locator("a[href]").evaluate_all(
            "(links,n) => [...new Set(links.slice(0,n).map(a=>a.hasAttribute('download')?'':a.href))]",
            self.config.max_links,
        )
        results = []
        for index, url in enumerate(urls):
            row = {"index": index, "outcome": "NOT_TESTED"}
            results.append(row)
            try:
                for _ in range(self.config.max_redirects + 1):
                    if not url or safe_url(url) != self.origin or urlsplit(url).fragment:
                        row["reason"] = "NOT_AN_IN_SCOPE_HTTP_LINK"
                        break
                    await self.approve(url, document=True, automated=True)
                    headers = self.profile.headers if self.profile and self.profile.matches(url) else None
                    response = await self.page.request.head(
                        url, headers=headers, max_redirects=0, max_retries=0,
                        timeout=min(3000, self.config.step_timeout_ms),
                    )
                    try:
                        category = classify_response(response.status, response.headers)
                        row.update(status=response.status, classification=category)
                        if category in RESTRICTED:
                            row["outcome"] = "RESTRICTED"
                        elif response.status in REDIRECTS:
                            locations = [v["value"] for v in response.headers_array if v["name"].lower() == "location"]
                            if len(locations) == 1 and locations[0].strip():
                                url = urljoin(url, locations[0])
                                continue
                        elif category == "SUCCESS":
                            row["outcome"] = "PASS"
                        elif response.status not in {405, 501} and category in ERROR_RESPONSES:
                            row["outcome"] = "FAIL"
                        break
                    finally:
                        await response.dispose()
            except (ValueError, TimeoutError, PlaywrightError, OSError):
                row["reason"] = "UNAVAILABLE_OR_OUT_OF_SCOPE"
        return results

    async def close(self, browser):
        await browser.close()
        if isinstance(self.guard, RedirectResponseGuard):
            await self.guard.close()
