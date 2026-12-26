from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, unquote, urlparse, urlsplit, urldefrag

from playwright.async_api import Error as PlaywrightError, TimeoutError as PlaywrightTimeoutError

from app.auth_policy import canonical_authentication_endpoint
from app.discovery import context_replacement_error, retry_dom_operation
from app.security import DestinationError, normalized_host, sanitize_url


AUTH_PATH_MARKERS = frozenset({
    "auth", "authorize", "authorization", "oauth", "oauth2", "oidc", "saml", "sso", "signin", "login", "idp",
})
AUTH_ENDPOINT_PATH_MARKERS = AUTH_PATH_MARKERS | frozenset({"acs", "callback", "token", "saml2", "wsfed"})
AUTH_ENDPOINT_SUFFIXES = AUTH_ENDPOINT_PATH_MARKERS | frozenset({"aspx", "cgi", "htm", "html", "jsp", "php"})
AUTH_BRIDGE_TERMINALS = frozenset({"consume", "resume"})
AUTH_BRIDGE_PARENTS = frozenset({"auth", "idp", "oauth", "oauth2", "oidc", "saml", "saml2", "sso", "wsfed"})
DESTRUCTIVE_ENDPOINT_PATH_MARKERS = frozenset({
    "approve", "buy", "checkout", "create", "delete", "destroy", "disable", "edit", "enable",
    "export", "import", "logout", "pay", "purchase", "reject", "remove", "save", "signout",
    "submit", "terminate", "update", "upload",
})


class AuthenticationObservationCancelled(asyncio.CancelledError):
    """An explicit scan cancellation, distinct from process/task shutdown."""


def authentication_endpoint_signal(url: str) -> bool:
    """Recognize protocol endpoint paths, never authorize using query values.

    Explicit operator approval is required for nonstandard endpoint paths. A
    business mutation does not become an SSO endpoint by adding an OAuth/SAML
    parameter or by placing it underneath a protocol-looking path segment.
    """
    try:
        parsed = urlparse(url)
        endpoint = canonical_authentication_endpoint(parsed._replace(query="", fragment="").geturl())
    except (TypeError, ValueError):
        return False
    path = unquote(urlsplit(endpoint).path).lower()
    tokens = {token for token in re.split(r"[^a-z0-9]+", path) if token}
    if tokens & DESTRUCTIVE_ENDPOINT_PATH_MARKERS:
        return False
    segments = path.rstrip("/").split("/")
    terminal = re.split(r"[._-]", segments[-1])
    # A protocol-looking parent grants no exception to arbitrary descendants.
    # In particular /oauth/business/allocate and allocate.oauth2 are not token
    # endpoints. Known suffixes preserve standard token.oauth2 / SSO.saml2.
    if not terminal or not all(token in AUTH_ENDPOINT_SUFFIXES for token in terminal[1:]):
        return False
    if terminal[0] in AUTH_ENDPOINT_PATH_MARKERS:
        return True
    # Some federation bridges finish at /saml/consume or /oauth/resume. Keep
    # those narrow spellings, never a generic /consume or /saml/api/consume.
    return bool(
        terminal[0] in AUTH_BRIDGE_TERMINALS and len(segments) >= 2
        and segments[-2] in AUTH_BRIDGE_PARENTS
    )


def origin_for_url(url: str) -> tuple[str, str, int | None]:
    parsed = urlparse(url)
    default_port = 443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None
    return parsed.scheme.lower(), normalized_host(parsed.hostname or ""), parsed.port or default_port


@dataclass
class NavigationDestination:
    raw_url: str
    started_at: float
    status: int | None = None

    @property
    def host(self) -> str:
        return normalized_host(urlparse(self.raw_url).hostname or "")


class NavigationTracker:
    def __init__(self, max_redirects: int):
        self.max_redirects = max_redirects
        self.destinations: list[NavigationDestination] = []
        self._seen: set[str] = set()

    def record_destination(
        self,
        url: str,
        *,
        now: float | None = None,
        allow_revisit: bool = False,
    ) -> None:
        normalized = urldefrag(url).url
        if normalized in self._seen and (
            not allow_revisit
            or not self.destinations
            or self.destinations[-1].raw_url == normalized
            or sum(destination.raw_url == normalized for destination in self.destinations) >= 2
        ):
            raise DestinationError("NAVIGATION_ERROR", "Redirect loop detected")
        if len(self.destinations) >= self.max_redirects + 1:
            raise DestinationError("NAVIGATION_ERROR", "Maximum redirect count exceeded")
        self._seen.add(normalized)
        self.destinations.append(NavigationDestination(normalized, now or time.perf_counter()))

    def record_response(self, url: str, status: int) -> None:
        normalized = urldefrag(url).url
        for destination in reversed(self.destinations):
            if destination.raw_url == normalized:
                destination.status = status
                return

    def reconcile_http_chain(self, chain: list[tuple[str, int | None]]) -> None:
        """Use Playwright's authoritative HTTP redirect chain when routing missed a hop."""
        normalized_chain = [(urldefrag(url).url, status) for url, status in chain]
        if len(normalized_chain) > len(self.destinations):
            now = time.perf_counter()
            self.destinations = [
                NavigationDestination(url, now + (index / 1000), status)
                for index, (url, status) in enumerate(normalized_chain)
            ]
            self._seen = {destination.raw_url for destination in self.destinations}
            return
        statuses = {url: status for url, status in normalized_chain}
        for destination in self.destinations:
            if destination.raw_url in statuses:
                destination.status = statuses[destination.raw_url]

    @property
    def redirect_count(self) -> int:
        return max(0, len(self.destinations) - 1)

    def redirects(self) -> list[dict]:
        redirects: list[dict] = []
        for index, (source, destination) in enumerate(
            zip(self.destinations, self.destinations[1:]),
            start=1,
        ):
            source_origin = origin_for_url(source.raw_url)
            destination_origin = origin_for_url(destination.raw_url)
            redirects.append({
                "redirect_number": index,
                "source_url": sanitize_url(source.raw_url),
                "destination_url": sanitize_url(destination.raw_url),
                "status": source.status,
                "source_host": source.host,
                "destination_host": destination.host,
                "redirect_type": "SAME_ORIGIN" if source_origin == destination_origin else "CROSS_ORIGIN",
                "same_origin": source_origin == destination_origin,
                "elapsed_ms": max(0, round((destination.started_at - source.started_at) * 1000)),
            })
        return redirects


def auth_protocol_signal(url: str, *, boundary_only: bool = False) -> bool:
    parsed = urlparse(url)

    def populated_keys(query: str) -> set[str]:
        return {
            key.lower() for key, values in parse_qs(query, keep_blank_values=True).items()
            if any(value.strip() for value in values)
        }

    keys = populated_keys(parsed.query)
    fragment_path, _, fragment_query = parsed.fragment.partition("?")
    keys.update(populated_keys(fragment_query))
    # OAuth implicit callbacks may carry their parameters directly in the fragment.
    if "=" in parsed.fragment and not fragment_query:
        keys.update(populated_keys(parsed.fragment))
    path_tokens = {
        token for token in re.split(r"[^a-z0-9]+", f"{parsed.path}/{fragment_path}".lower()) if token
    }
    callback = bool({"code", "id_token", "error"} & keys and "state" in keys)
    authorization = "client_id" in keys and bool({"redirect_uri", "response_type"} & keys)
    path_signal = bool(path_tokens & AUTH_PATH_MARKERS)
    if boundary_only:
        # Protocol words inside a public documentation/audit route are weak
        # navigation hints, not evidence that the application requires login.
        # Keep explicit login endpoints and populated protocol parameters.
        login_endpoints = {"login", "signin", "sign-in", "log-in"}
        path_signal = any(
            path.rstrip("/").rsplit("/", 1)[-1].lower() in login_endpoints
            for path in (parsed.path, fragment_path)
        )
    return bool(
        {"samlrequest", "samlresponse"} & keys or path_signal
        or authorization or callback
    )


def authentication_form_signal(post_data: str | None) -> bool:
    if not post_data:
        return False
    try:
        values = {
            key.lower(): value for key, value in parse_qs(post_data, keep_blank_values=True).items()
            if any(item.strip() for item in value)
        }
    except (TypeError, ValueError):
        return False
    keys = set(values)
    # Generic business forms frequently contain state/error. Neither is proof of SSO.
    return bool(
        {"samlrequest", "samlresponse"} & keys
        or ("state" in keys and {"code", "id_token", "error"} & keys)
    )


def oauth_token_form_signal(post_data: str | None) -> bool:
    """Recognize browser OAuth code/refresh exchanges, never password grants.

    This is only protocol evidence, not authorization. The caller must still
    require an active flow, explicitly approved destination, trusted initiating
    frame, and independent network/TLS validation. Payloads are never retained.
    """
    if not post_data or len(post_data) > 64 * 1024:
        return False
    try:
        values = parse_qs(post_data, keep_blank_values=True, max_num_fields=100)
    except (TypeError, ValueError):
        return False
    # Duplicate protocol fields are ambiguous; do not choose one silently.
    if any(len(items) != 1 for items in values.values()):
        return False
    grant = values.get("grant_type", [""])[0]
    required = {"authorization_code": "code", "refresh_token": "refresh_token"}.get(grant)
    return bool(required and values.get(required, [""])[0].strip())


def oauth_refresh_grant_signal(post_data: str | None) -> bool:
    """Recognize only an OAuth refresh-token grant (session renewal).

    Authorization-code and password grants are excluded: this evidence lets an
    already authenticated application renew its own session, never sign in.
    """
    if not oauth_token_form_signal(post_data):
        return False
    return parse_qs(post_data or "", keep_blank_values=True).get("grant_type", [""])[0] == "refresh_token"


def json_refresh_grant_signal(post_data: str | None) -> bool:
    """A JSON-encoded refresh-token exchange (many SPAs and API gateways).

    Requires an actual refresh token value; sign-in fields never qualify.
    """
    if not post_data or len(post_data) > 64 * 1024 or not post_data.lstrip().startswith("{"):
        return False
    try:
        payload = json.loads(post_data)
    except ValueError:
        return False
    if not isinstance(payload, dict):
        return False
    keys = {str(key).lower().replace("_", "").replace("-", ""): value for key, value in payload.items()}
    if {"password", "username", "code", "otp"} & set(keys):
        return False
    token = keys.get("refreshtoken")
    grant = keys.get("granttype")
    return bool(isinstance(token, str) and token.strip() and grant in (None, "refresh_token"))


RENEWAL_PATH_WORDS = frozenset({"refresh", "renew", "renewal", "keepalive", "heartbeat", "extend", "silent"})
SESSION_PATH_WORDS = frozenset({
    "token", "tokens", "session", "sessions", "auth", "oauth", "oauth2", "oidc", "jwt", "sso",
    "identity", "access", "login",
})
NOT_RENEWAL_PATH_WORDS = frozenset({
    "logout", "signout", "revoke", "register", "signup", "password", "delete", "remove",
})


def session_renewal_path_signal(url: str) -> bool:
    """A portal endpoint whose name says it renews/keeps alive the session."""
    try:
        path = urlparse(url).path or ""
    except ValueError:
        return False
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", path)
    words = {word for word in re.split(r"[^a-z0-9]+", spaced.lower()) if word}
    if "keep" in words and "alive" in words:
        words.add("keepalive")
    return bool(words & RENEWAL_PATH_WORDS and words & SESSION_PATH_WORDS
                and not words & NOT_RENEWAL_PATH_WORDS)


def refresh_token_exchange_signal(post_data: str | None) -> bool:
    return oauth_refresh_grant_signal(post_data) or json_refresh_grant_signal(post_data)


@dataclass
class AuthenticationNavigationPolicy:
    """Track an SSO navigation chain without broadening crawler or resource scope."""

    approved_hosts: frozenset[str] = frozenset()
    active: bool = False
    approved_endpoints: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        self.approved_hosts = frozenset(normalized_host(host) for host in self.approved_hosts)
        self.approved_endpoints = frozenset(
            canonical_authentication_endpoint(endpoint) for endpoint in self.approved_endpoints
        )

    def allows_authentication_endpoint(self, url: str) -> bool:
        """Endpoint evidence is separate from host and transaction approval."""
        try:
            parsed = urlparse(url)
            endpoint = canonical_authentication_endpoint(parsed._replace(query="", fragment="").geturl())
        except (TypeError, ValueError):
            return False
        return endpoint in self.approved_endpoints or authentication_endpoint_signal(endpoint)

    def is_approved_authentication_source(self, url: str, *, portal_scoped: bool = False) -> bool:
        """Require an actual HTTP(S) source before considering host approval."""
        try:
            parsed = urlparse(url)
            if (
                parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.port is not None and not 1 <= parsed.port <= 65535
            ):
                return False
            return portal_scoped or normalized_host(parsed.hostname) in self.approved_hosts
        except (TypeError, ValueError):
            return False

    def observe(self, url: str, method: str = "GET") -> None:
        # A denied mutation must not manufacture an active authentication chain.
        if method.upper() in {"GET", "HEAD"}:
            host = normalized_host(urlparse(url).hostname or "")
            self.active = self.active or auth_protocol_signal(url) or host in self.approved_hosts

    def allows_main_frame_method(
        self, method: str, url: str, post_data: str | None = None, *, portal_scoped: bool = False,
        source_url: str | None = None, source_portal_scoped: bool = False,
    ) -> bool:
        normalized_method = method.upper()
        url_signal = auth_protocol_signal(url)
        if normalized_method in {"GET", "HEAD", "OPTIONS"}:
            self.observe(url, normalized_method)
            return True
        if normalized_method != "POST":
            return False
        if source_url is not None:
            # Runtime callers supply the initiating document or preceding HTTP
            # redirect destination. Unknown GET navigation cannot manufacture
            # authorization to POST from an unapproved authentication-looking
            # page. None preserves the legacy direct API; an empty source does
            # not grant approval and must remain fail-closed at runtime.
            if not self.is_approved_authentication_source(source_url, portal_scoped=source_portal_scoped):
                return False
        form_signal = authentication_form_signal(post_data)
        host_approved = normalized_host(urlparse(url).hostname or "") in self.approved_hosts
        # IdP POSTs require explicit host approval AND protocol evidence. Portal
        # callbacks may finish an already observed flow, never initiate arbitrary POSTs.
        error_response = bool(
            post_data and "error" in {key.lower() for key in parse_qs(post_data)}
        )
        allowed = self.active and form_signal and self.allows_authentication_endpoint(url) and (not error_response or url_signal) and (
            host_approved or portal_scoped
        )
        if allowed:
            self.active = True
        return allowed


    def allows_browser_request(
        self,
        method: str,
        url: str,
        post_data: str | None = None,
        *,
        resource_type: str,
        document_navigation: bool,
        source_url: str,
        source_portal_scoped: bool = False,
        portal_scoped: bool = False,
    ) -> bool:
        """Supplement top-level navigation policy for explicit SSO bridges.

        Auth iframe navigations and OAuth fetches are not business resources.
        They are nevertheless *not* a blanket resource-host exception: require
        an already observed flow, approved source/destination and concrete
        protocol evidence. Independent destination/redirect SSRF checks remain
        mandatory before dispatch. This function never sends/replays requests.
        """
        if not self.is_approved_authentication_source(source_url, portal_scoped=source_portal_scoped):
            return False
        destination_host = normalized_host(urlparse(url).hostname or "")
        host_approved = destination_host in self.approved_hosts
        normalized_method = method.upper()
        url_signal = auth_protocol_signal(url)
        if document_navigation:
            if normalized_method in {"GET", "HEAD", "OPTIONS"}:
                allowed = bool(url_signal and (host_approved or self.active and portal_scoped))
                if allowed:
                    # An explicitly approved GET identity iframe can begin the
                    # flow. A mutating request can never manufacture that state.
                    self.observe(url, normalized_method)
                return allowed
            return self.allows_main_frame_method(
                normalized_method, url, post_data, portal_scoped=portal_scoped,
                source_url=source_url, source_portal_scoped=source_portal_scoped,
            )
        if (
            resource_type.lower() in {"xhr", "fetch"} and host_approved and source_portal_scoped
            and normalized_method == "POST" and self.allows_authentication_endpoint(url)
            and oauth_refresh_grant_signal(post_data)
        ):
            # A restored session never runs an interactive flow, so the
            # application's own token renewal must not require one. Only a
            # refresh-token grant from a portal document to an explicitly
            # approved identity host/endpoint qualifies.
            return True
        if not self.active or resource_type.lower() not in {"xhr", "fetch"} or not host_approved:
            return False
        if normalized_method in {"GET", "HEAD", "OPTIONS"}:
            return url_signal
        return bool(
            normalized_method == "POST" and self.allows_authentication_endpoint(url)
            and oauth_token_form_signal(post_data)
        )


    def allows_redirect(
        self, method: str, source_url: str, destination_url: str, *,
        document_navigation: bool, authentication_form: bool = False,
        oauth_token_form: bool = False, source_portal_scoped: bool = False,
        destination_portal_scoped: bool = False,
    ) -> bool:
        """Validate a naturally followed auth redirect using safe protocol facts.

        CDP supplies only booleans derived from the browser's existing request
        body. Absent token-body evidence fails closed for preserved POSTs; no
        source URL alone can authorize an OAuth fetch mutation. Destination
        URL/port/DNS validation is still performed by the redirect guard caller.
        """
        if not self.active:
            return False
        if not self.is_approved_authentication_source(source_url, portal_scoped=source_portal_scoped):
            return False
        source_host = normalized_host(urlparse(source_url).hostname or "")
        destination_host = normalized_host(urlparse(destination_url).hostname or "")
        normalized_method = method.upper()
        if document_navigation:
            return bool(
                normalized_method in {"GET", "HEAD", "OPTIONS", "POST"}
                and (
                    authentication_form and self.allows_authentication_endpoint(destination_url)
                    if normalized_method == "POST"
                    else authentication_form or auth_protocol_signal(source_url)
                )
                and (destination_portal_scoped or destination_host in self.approved_hosts)
            )
        if source_host not in self.approved_hosts or destination_host not in self.approved_hosts:
            return False
        destination_token = urlparse(destination_url).path.rstrip("/").rsplit("/", 1)[-1].lower() == "token"
        if not (
            self.allows_authentication_endpoint(destination_url)
            if normalized_method == "POST"
            else auth_protocol_signal(destination_url) or destination_token
        ):
            return False
        if normalized_method in {"GET", "HEAD", "OPTIONS"}:
            return bool(oauth_token_form or auth_protocol_signal(source_url))
        return normalized_method == "POST" and oauth_token_form


    def identifies_authentication_attempt(
        self, method: str, url: str, post_data: str | None, *,
        resource_type: str, document_navigation: bool, portal_scoped: bool,
    ) -> bool:
        """Classify a denied SSO request, not authorize or activate its flow.

        Protocol words on assets/business endpoints are insufficient evidence
        that authentication failed. POST navigation needs an actual protocol
        form; API exchanges additionally require explicit identity-host scope.
        """
        if not self.active:
            return False
        normalized_method = method.upper()
        if document_navigation:
            if normalized_method == "POST":
                return authentication_form_signal(post_data) and self.allows_authentication_endpoint(url)
            return bool(
                normalized_method in {"GET", "HEAD", "OPTIONS"}
                and auth_protocol_signal(url, boundary_only=portal_scoped)
            )
        if normalized_method != "POST" or resource_type.lower() not in {"xhr", "fetch"}:
            return False
        host = normalized_host(urlparse(url).hostname or "")
        return bool(
            host in self.approved_hosts and self.allows_authentication_endpoint(url)
            and oauth_token_form_signal(post_data)
        )

    def diagnose_blocked_request(
        self, method: str, url: str, post_data: str | None, *,
        resource_type: str, document_navigation: bool, portal_scoped: bool,
        source_url: str, source_portal_scoped: bool = False, main_frame: bool = False,
    ) -> dict[str, Any] | None:
        """Explain denied protocol traffic without granting or activating a flow.

        Diagnosis must also work when identity-host approval or flow evidence is
        missing. Actual form/grant evidence distinguishes those configuration
        failures from unrelated business requests with authentication-like paths.
        Only a trusted source and matching protocol can limit app authentication;
        an unrelated frame cannot invalidate a successfully rendered portal.
        No URL parameters, form fields or credential values leave this method.
        """
        normalized_method = method.upper()
        destination_host = normalized_host(urlparse(url).hostname or "")
        source_host = normalized_host(urlparse(source_url).hostname or "")
        source_approved = self.is_approved_authentication_source(source_url, portal_scoped=source_portal_scoped)
        destination_approved = destination_host in self.approved_hosts
        endpoint_matches = True
        if document_navigation and normalized_method == "POST" and authentication_form_signal(post_data):
            protocol = "AUTHENTICATION_FORM"
            destination_approved = destination_approved or portal_scoped
            endpoint_matches = self.allows_authentication_endpoint(url)
        elif (
            not document_navigation and normalized_method == "POST"
            and resource_type.lower() in {"xhr", "fetch"}
            and oauth_token_form_signal(post_data)
        ):
            protocol = "OAUTH_TOKEN"
            endpoint_matches = self.allows_authentication_endpoint(url)
        elif (
            document_navigation and self.active
            and normalized_method in {"GET", "HEAD", "OPTIONS"}
            and auth_protocol_signal(url, boundary_only=portal_scoped)
        ):
            protocol = "AUTHENTICATION_NAVIGATION"
            destination_approved = destination_approved or portal_scoped
        else:
            return None
        # An identity provider page posting its own sign-in form to itself in
        # the main frame is that provider's sign-in step reached by the portal's
        # navigation. The actionable cause is the unapproved identity host, and
        # the blocked step does prevent the route from signing in.
        identity_self_post = bool(
            protocol == "AUTHENTICATION_FORM" and main_frame and not source_approved
            and source_host and source_host == destination_host and not portal_scoped
            and endpoint_matches
        )
        if identity_self_post:
            reason = (
                "AUTHENTICATION_HOST_NOT_APPROVED" if self.approved_hosts
                else "AUTHENTICATION_HOSTS_REQUIRED"
            )
        elif not source_approved:
            reason = "AUTHENTICATION_SOURCE_NOT_APPROVED"
        elif not endpoint_matches:
            reason = "AUTHENTICATION_PROTOCOL_MISMATCH"
        elif not destination_approved:
            reason = (
                "AUTHENTICATION_HOST_NOT_APPROVED" if self.approved_hosts
                else "AUTHENTICATION_HOSTS_REQUIRED"
            )
        elif not self.active:
            reason = "AUTHENTICATION_FLOW_NOT_ACTIVE"
        else:
            reason = "AUTHENTICATION_POLICY_BLOCKED"
        return {
            "reason": reason,
            "protocol": protocol,
            "destination_host": destination_host,
            "source_host": source_host,
            "source_approved": source_approved,
            "destination_approved": destination_approved,
            "flow_active": self.active,
            "affects_authentication": bool((source_approved or identity_self_post) and endpoint_matches),
            # Host the operator would have to approve for this sign-in step.
            "suggested_authentication_host": (
                destination_host if reason in {"AUTHENTICATION_HOSTS_REQUIRED", "AUTHENTICATION_HOST_NOT_APPROVED"}
                else None
            ),
        }


async def settle_authentication_navigation(
    page: Any,
    *,
    in_portal_scope: Callable[[str], bool],
    detect_signals: Callable[[Any], Awaitable[Any]],
    timeout_ms: int,
    flow_active: bool = False,
    status: int | None = None,
    current_status: Callable[[], int | None] | None = None,
    challenge_observed: Callable[[], bool] | None = None,
    is_approved_authentication_host: Callable[[str], bool] | None = None,
    application_ready: Callable[[Any], Awaitable[bool]] | None = None,
    application_readiness_timeout_ms: int | None = None,
    cancel_event: asyncio.Event | None = None,
) -> dict[str, Any]:
    """Observe natural SSO redirects; never submit forms or alter browser security.

    DOMContentLoaded is not authentication completion: auto-post and callback
    scripts can still be running. Only an application surface ends that wait.
    Interactive login/MFA pages stop immediately for honest classification.
    An optional read-only readiness predicate keeps observing the bootstrap
    document until its actual application criteria are met, not for a fixed
    redirect quiet window. Callers without it retain their existing behavior.
    """
    started = time.perf_counter()
    deadline = started + max(0, timeout_ms) / 1000
    active = flow_active
    pending_stage = "AUTHENTICATION_PENDING"
    bootstrap_deadline: float | None = None
    document_changed = asyncio.Event()
    document_generation = 0
    listeners: list[tuple[str, Callable[..., None]]] = []

    def main_frame_navigated(frame: Any) -> None:
        nonlocal document_generation, bootstrap_deadline
        if frame is getattr(page, "main_frame", frame):
            document_generation += 1
            current_url = page.url
            portal_scoped = in_portal_scope(current_url)
            if not portal_scoped or auth_protocol_signal(current_url, boundary_only=True):
                # A new authentication document has its own observations; an
                # earlier application-shell budget cannot truncate its flow.
                bootstrap_deadline = None
            document_changed.set()

    def document_loaded(*_args: Any) -> None:
        document_changed.set()

    async def cancellable(operation: Awaitable[Any]) -> Any:
        if cancel_event is None:
            return await operation
        # Cancellation must also interrupt a slow DOM/readiness inspection,
        # rather than waiting for its entire authentication deadline.
        task = asyncio.ensure_future(operation)
        cancelled = asyncio.create_task(cancel_event.wait())
        try:
            await asyncio.wait({task, cancelled}, return_when=asyncio.FIRST_COMPLETED)
            if cancelled.done() and cancelled.result():
                raise AuthenticationObservationCancelled
            return await task
        finally:
            task.cancel()
            cancelled.cancel()
            await asyncio.gather(task, cancelled, return_exceptions=True)

    def result(stage: str, *, completed: bool = False, timed_out: bool = False,
               password: bool = False, mfa: bool = False) -> dict[str, Any]:
        return {
            "stage": stage, "completed": completed, "timed_out": timed_out,
            "password_form": password, "mfa_form": mfa,
            "elapsed_ms": round((time.perf_counter() - started) * 1000),
            "final_host": normalized_host(urlparse(page.url).hostname or ""),
        }

    async def observe_document() -> tuple[str, bool, bool, int | None, bool, bool, bool]:
        """Read one consistent document snapshot; an auth bridge may replace it."""
        nonlocal pending_stage, bootstrap_deadline
        generation = document_generation
        current_url = page.url
        signals = await detect_signals(page)
        if isinstance(signals, dict):
            password = bool(signals.get("password_form"))
            mfa = bool(signals.get("mfa_form"))
        else:
            password, mfa = map(bool, signals)
        effective_status = current_status() if current_status is not None else status
        portal_scoped = in_portal_scope(current_url)
        approved_external_identity = bool(
            not portal_scoped and is_approved_authentication_host is not None
            and is_approved_authentication_host(normalized_host(urlparse(current_url).hostname or ""))
        )
        auth_surface = auth_protocol_signal(current_url, boundary_only=portal_scoped) or approved_external_identity
        if active and not auth_surface and not password and not mfa:
            # A protocol auto-post form is concrete bridge evidence both inside
            # and outside portal scope. Observe it; never submit it ourselves.
            auth_surface = await page.evaluate("""() => Array.from(document.forms).some(form => {
                if (form.method.toUpperCase() !== 'POST') return false;
                const fields = new Map(Array.from(form.elements)
                    .filter(field => field.name && typeof field.value === 'string' && field.value.trim())
                    .map(field => [field.name.toLowerCase(), true]));
                return fields.has('samlrequest') || fields.has('samlresponse') ||
                    (fields.has('state') && (fields.has('code') || fields.has('id_token')));
            })""")
        ready = True
        if (
            portal_scoped and not auth_surface and not password and not mfa
            and (effective_status is None or effective_status < 400)
        ):
            pending_stage = "APPLICATION_BOOTSTRAP_PENDING"
            if application_ready is not None:
                readiness_deadline = bootstrap_deadline
                if readiness_deadline is None and application_readiness_timeout_ms is not None:
                    readiness_deadline = time.perf_counter() + max(0, application_readiness_timeout_ms) / 1000
                if readiness_deadline is None:
                    ready = bool(await application_ready(page))
                else:
                    async with asyncio.timeout(max(0.001, min(deadline, readiness_deadline) - time.perf_counter())):
                        ready = bool(await application_ready(page))
                    if not ready:
                        bootstrap_deadline = readiness_deadline
        else:
            pending_stage = "AUTHENTICATION_PENDING"
            bootstrap_deadline = None
        if page.url != current_url or document_generation != generation:
            # A frame's URL and DOM evidence must describe the same document.
            # Retrying this read-only snapshot cannot replay an SSO submission.
            raise PlaywrightError("Execution context was destroyed during authentication observation")
        return current_url, password, mfa, effective_status, portal_scoped, bool(auth_surface), ready

    try:
        # Real Playwright pages can wake immediately for document replacement.
        # Lightweight existing callers without an event API use URL observation.
        if callable(getattr(page, "on", None)) and callable(getattr(page, "remove_listener", None)):
            for event, listener in (
                ("framenavigated", main_frame_navigated),
                ("domcontentloaded", document_loaded),
                ("load", document_loaded),
            ):
                page.on(event, listener)
                listeners.append((event, listener))
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise AuthenticationObservationCancelled
            if challenge_observed and challenge_observed():
                return result("CHALLENGE_REQUIRED")
            document_changed.clear()
            attempt_url, attempt_generation = page.url, document_generation
            try:
                current_url, password, mfa, effective_status, portal_scoped, auth_surface, ready = await cancellable(
                    retry_dom_operation(
                        page, observe_document,
                        timeout_ms=max(1, round((min(deadline, bootstrap_deadline or deadline) - time.perf_counter()) * 1000)),
                    )
                )
            except asyncio.TimeoutError:
                return result(pending_stage, timed_out=True)
            except PlaywrightError as error:
                # A multi-hop redirect chain can outlast the bounded retries;
                # the observation deadline, not the retry count, is authoritative.
                if not context_replacement_error(error) or (
                    page.url == attempt_url and document_generation == attempt_generation
                ):
                    # Only an observed document replacement is transient.
                    raise
                if (min(deadline, bootstrap_deadline or deadline) - time.perf_counter()) <= 0:
                    return result(pending_stage, timed_out=True)
                await cancellable(asyncio.sleep(0.05))
                continue
            if mfa:
                return result("MFA_REQUIRED", mfa=True, password=password)
            if password:
                return result("LOGIN_REQUIRED", password=True)
            if effective_status is not None and effective_status >= 400:
                return result("HTTP_ERROR")
            active = active or auth_surface
            if portal_scoped and not auth_surface and ready:
                return result("APPLICATION", completed=True)
            if not auth_surface and not portal_scoped:
                # An active chain alone does not authorize an unrelated destination.
                return result("OUTSIDE_PORTAL")
            if not active and not portal_scoped:
                return result("OUTSIDE_PORTAL")
            remaining_ms = (min(deadline, bootstrap_deadline or deadline) - time.perf_counter()) * 1000
            if remaining_ms <= 0:
                return result(pending_stage, timed_out=True)
            try:
                # Poll DOM-only readiness/form changes within the same deadline;
                # this is an observation cadence, not evidence of readiness or a
                # target-performance measurement. Never depend on networkidle.
                observation_ms = max(1, min(250, remaining_ms))
                if listeners:
                    await cancellable(asyncio.wait_for(document_changed.wait(), observation_ms / 1000))
                else:
                    await cancellable(page.wait_for_url(
                        lambda url: str(url) != current_url,
                        wait_until="domcontentloaded", timeout=observation_ms,
                    ))
            except (asyncio.TimeoutError, PlaywrightTimeoutError):
                continue
    finally:
        for event, listener in listeners:
            page.remove_listener(event, listener)


# Generic URL parameters that bot-protection services add to challenge pages.
BROWSER_CHALLENGE_PARAMETERS = frozenset({"__cf_chl_rt_tk", "__cf_chl_tk", "challenge_token", "captcha_token"})


def browser_challenge_signal(url: str) -> bool:
    try:
        return bool(BROWSER_CHALLENGE_PARAMETERS & {name.lower() for name in parse_qs(urlparse(url).query)})
    except (TypeError, ValueError):
        return False


def classify_authentication(
    *,
    authentication_mode: str,
    status: int | None,
    final_url: str,
    target_in_scope: bool,
    error_classification: str | None,
    password_form: bool = False,
    mfa_form: bool = False,
    access_restricted: bool = False,
    challenge_detected: bool = False,
) -> str:
    auth_surface = password_form or auth_protocol_signal(final_url, boundary_only=target_in_scope)
    if error_classification:
        if error_classification == "TIMEOUT" and auth_surface:
            return "AUTH_TIMEOUT"
        return error_classification
    if challenge_detected or (status in {403, 429, 503} and browser_challenge_signal(final_url)):
        # Bot protection challenged the automated browser. It is never
        # bypassed and is not an authentication outcome.
        return "CHALLENGE_REQUIRED"
    if status == 401:
        return "AUTH_REQUIRED" if authentication_mode == "none" else "AUTH_FAILED"
    if status in {403, 429} or access_restricted:
        return "ACCESS_RESTRICTED"
    if mfa_form:
        return "MFA_REQUIRED"
    if auth_surface:
        if authentication_mode == "storage_state":
            return "SESSION_EXPIRED"
        if authentication_mode == "none":
            return "AUTH_REQUIRED"
        return "AUTH_FAILED"
    if status is not None and status >= 400:
        return "HTTP_ERROR"
    if not target_in_scope:
        return "NAVIGATION_ERROR"
    return "PASS"


def classify_navigation_error(error: str) -> str:
    upper = error.upper()
    if "ERR_CERT_" in upper or "ERR_SSL_" in upper:
        return "TLS_ERROR"
    if "ERR_NAME_NOT_RESOLVED" in upper or "COULD NOT BE RESOLVED" in upper:
        return "DNS_ERROR"
    if "TIMEOUT" in upper or "TIMED OUT" in upper:
        return "TIMEOUT"
    if any(marker in upper for marker in (
        "ERR_CONNECTION_",
        "ERR_NETWORK_",
        "ERR_INTERNET_DISCONNECTED",
        "NETWORK POLICY",
    )):
        return "NETWORK_ERROR"
    return "NAVIGATION_ERROR"
