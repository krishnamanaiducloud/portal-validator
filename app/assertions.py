"""Bounded, passive assertions over the current Playwright browser context."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from dataclasses import dataclass
from typing import Annotated, Literal
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.navigation import origin_for_url
from app.network import normalize_api_endpoint, request_identity
from app.response_classification import classify_response
from app.security import is_sensitive_key


MAX_JSON_BYTES = 128 * 1024
MAX_OBSERVATIONS = 256
MAX_PENDING = 16
MAX_DOCUMENTS = 4096
_ACCESS = {"CHALLENGE_REQUIRED", "AUTHENTICATION_REQUIRED", "FORBIDDEN", "RATE_LIMITED"}
_FIELDS = {
    "http": {"expected_status"},
    "api": {"expected_status", "method"},
    "json": {"json_pointer", "equals", "method"},
    "dom": {"selector", "contains"},
    "response_time": {"source", "max_ms", "method"},
}


class Assertion(BaseModel):
    """A declarative check. No script, URL, regex, request body or header input."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, hide_input_in_errors=True,
                              allow_inf_nan=False)
    kind: Literal["http", "api", "json", "dom", "response_time"]
    path: str = Field("/", max_length=1024, repr=False)
    method: Literal["GET", "HEAD", "POST"] = "GET"
    source: Literal["document", "api"] = "document"
    expected_status: int = Field(200, ge=200, le=599)
    max_ms: int | None = Field(None, ge=1, le=600000)
    selector: str | None = Field(None, min_length=1, max_length=256, repr=False, exclude=True)
    contains: str | None = Field(None, min_length=1, max_length=256, repr=False, exclude=True)
    json_pointer: str | None = Field(None, max_length=512, repr=False, exclude=True)
    equals: str | bool | int | float | None = Field(None, repr=False, exclude=True)

    @model_validator(mode="after")
    def validate_rule(self):
        if self.model_fields_set - {"kind", "path"} - _FIELDS[self.kind]:
            raise ValueError("Unsupported field for assertion kind")
        path, marker, fragment = self.path.partition("#")
        if marker and (self.kind != "dom" or not fragment):
            raise ValueError("Only a DOM check can specify a hash route")
        for value in (path, fragment) if marker else (path,):
            if (not re.fullmatch(r"/[A-Za-z0-9._~/-]*", value) or "//" in value
                    or any(part in {".", ".."} for part in value.split("/"))):
                raise ValueError("Use a normalized absolute path without a host or query")
        if self.kind == "response_time" and (
            self.max_ms is None or self.source == "document" and self.method != "GET"
        ):
            raise ValueError("A response time limit and compatible source are required")
        if self.kind == "dom":
            # A small CSS subset supports stable test IDs, classes, labels,
            # child/descendant combinators and literal attribute comparisons.
            if (not self.selector or not self.selector.strip() or ">>" in self.selector
                    or re.search(r"\[\s*(?:value|href|src|srcdoc|style)\b", self.selector, re.I)
                    or not re.fullmatch(r"""[a-zA-Z0-9_ .#>\[\]="'-]+""", self.selector)):
                raise ValueError("A simple CSS selector is required")
        if self.kind == "json":
            pointer = self.json_pointer
            if (pointer is None or (pointer and not pointer.startswith("/"))
                    or re.search(r"~(?![01])|[\x00-\x1f]", pointer)
                    or pointer.count("/") > 32 or any(is_sensitive_key(part) for part in pointer.split("/"))):
                raise ValueError("Use a non-sensitive JSON Pointer")
            if isinstance(self.equals, str) and len(self.equals) > 512:
                raise ValueError("JSON comparison value is too long")
        return self

    @property
    def api(self) -> bool:
        return self.kind in {"api", "json"} or self.kind == "response_time" and self.source == "api"

    @property
    def endpoint(self) -> str:
        path, _, fragment = self.path.partition("#")
        return normalize_api_endpoint(path) + ("#" + normalize_api_endpoint(fragment) if fragment else "")


AssertionList = Annotated[list[Assertion], Field(max_length=50)]


@dataclass
class _Observation:
    document: int
    outcome: str = "NOT_TESTED"
    reason: str = "RESPONSE_INCOMPLETE"
    status: int | None = None
    response_ms: int | None = None
    timing_source: str | None = None

    def check(self, passed: bool, reason: str):
        self.outcome, self.reason = ("PASS", "MATCHED") if passed else ("FAIL", reason)


def _compare_json(rule: Assertion, value, observation: _Observation):
    for part in (rule.json_pointer or "").split("/")[1:]:
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict) and key in value:
            value = value[key]
        elif (isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]{0,8}", key)
              and int(key) < len(value)):
            value = value[int(key)]
        else:
            observation.check(False, "JSON_PATH_MISSING")
            return
    # Distinguish a missing expectation (existence check) from explicit null.
    equal = type(value) is type(rule.equals) and value == rule.equals
    observation.check("equals" not in rule.model_fields_set or equal, "JSON_VALUE_MISMATCH")


def _reject_constant(_):
    raise ValueError("Non-finite value")


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous JSON field")
    return result


_DOM = """rules => rules.map(({selector, contains}) => {
  try {
    const node = document.querySelector(selector);
    const box = node && node.getBoundingClientRect();
    if (!box || box.width <= 0 || box.height <= 0 ||
        ['hidden', 'collapse'].includes(getComputedStyle(node).visibility)) return 'ELEMENT_NOT_VISIBLE';
    if (contains !== null && !(node.innerText || '').includes(contains)) return 'TEXT_MISMATCH';
    return 'MATCHED';
  } catch { return 'INVALID_SELECTOR'; }
})"""


class AssertionObserver:
    """Observe all matching occurrences, then reconcile with document readiness.

    Results never contain values, selectors, query strings, response bodies,
    raw exception text, request data or observed DOM content.
    """

    def __init__(self, assertions: AssertionList, target: str):
        self.rules = tuple(assertions)
        try:
            self.origin = origin_for_url(target)
        except ValueError:
            self.origin = None  # The scan's preflight reports invalid targets.
        self._rows: list[list[_Observation]] = [[] for _ in self.rules]
        self._context = None
        self._pending: set[asyncio.Task] = set()
        self._timings = any(rule.kind == "response_time" for rule in self.rules)
        self._starts: WeakKeyDictionary = WeakKeyDictionary()
        self._documents: dict[int, int] = {}
        self._sequence = 0
        self._ready: set[int] = set()
        self._barriers: dict[int, str] = {}
        self._dom: dict[tuple[int, int], _Observation] = {}
        self._limited: set[int] = set()
        self._bytes = 0

    def attach(self, context) -> None:
        if self.rules and self._context is None:
            self._context = context
            if self._timings:
                context.on("request", self._start)
            context.on("response", self._observe)

    def _start(self, request) -> None:
        if len(self._starts) < MAX_OBSERVATIONS and request.resource_type in {"document", "xhr", "fetch"}:
            self._starts[request_identity(request)] = time.perf_counter()

    def _document(self, page, *, new=False) -> int:
        key = id(request_identity(page))
        if new or key not in self._documents:
            if self._sequence >= MAX_DOCUMENTS:
                self._limited.update(range(len(self.rules)))
                return 0
            self._sequence += 1
            self._documents[key] = self._sequence
        return self._documents[key]

    def _observe(self, response) -> None:
        try:
            request = response.request
            if request.resource_type not in {"document", "xhr", "fetch"}:
                return
            frame = request.frame
            if frame.parent_frame is not None:
                return
            api = request.resource_type != "document"
            document = self._document(frame.page, new=not api)
            if not document or origin_for_url(response.url) != self.origin:
                return
            path = urlsplit(response.url).path or "/"
            headers = response.headers
            status = response.status
            classification = classify_response(status, headers)
        except Exception:
            # Detached frames and service workers lack trustworthy ownership.
            return
        if not api and classification in _ACCESS:
            self._barriers[document] = classification
        matches = []
        for index, rule in enumerate(self.rules):
            if (rule.kind == "dom" or rule.api != api or rule.method != request.method
                    or rule.path != path):
                continue
            if len(self._rows[index]) >= MAX_OBSERVATIONS or len(self._pending) >= MAX_PENDING:
                self._limited.add(index)
                continue
            row = _Observation(document, status=status)
            self._rows[index].append(row)
            if classification in _ACCESS:
                row.reason = classification
            elif api and 200 <= status < 300 and "text/html" in headers.get("content-type", "").lower():
                row.reason = "UNEXPECTED_HTML"
            elif rule.kind in {"http", "api"} and classification != "SUCCESS":
                row.check(status == rule.expected_status, "STATUS_MISMATCH")
            elif classification != "SUCCESS":
                row.reason = "NON_SUCCESS_RESPONSE"
            else:
                matches.append((rule, row))
        if matches:
            task = asyncio.create_task(self._evaluate_response(response, matches))
            self._pending.add(task)
            task.add_done_callback(self._pending.discard)

    async def _evaluate_response(self, response, matches) -> None:
        try:
            async with asyncio.timeout(3):
                if await response.finished() or getattr(response.request, "failure", None):
                    return
                json_matches = []
                for rule, row in matches:
                    if rule.kind in {"http", "api"}:
                        row.check(row.status == rule.expected_status, "STATUS_MISMATCH")
                        continue
                    if rule.kind == "json":
                        json_matches.append((rule, row))
                        continue
                    elapsed = response.request.timing.get("responseEnd")
                    source = "PLAYWRIGHT"
                    if not isinstance(elapsed, (int, float)) or elapsed < 0:
                        # Firefox can expose -1 on intercepted responses. Use
                        # actual callback times, never substitute a zero.
                        start = self._starts.get(request_identity(response.request)) if self._starts else None
                        if start is not None:
                            elapsed = (time.perf_counter() - start) * 1000
                            source = "OBSERVER"
                    if isinstance(elapsed, (int, float)) and math.isfinite(elapsed) and elapsed >= 0:
                        row.response_ms = round(elapsed)
                        row.timing_source = source
                        row.check(elapsed <= rule.max_ms, "RESPONSE_TOO_SLOW")
                    else:
                        row.reason = "TIMING_UNAVAILABLE"
                if json_matches:
                    await self._evaluate_json(response, json_matches)
        except Exception:
            # Incomplete, canceled and inaccessible transfers remain untested.
            return

    async def _evaluate_json(self, response, matches) -> None:
        headers = response.headers
        media = headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media != "application/json" and not media.endswith("+json"):
            for _, row in matches:
                row.reason = "EXPECTED_JSON_CONTENT_TYPE"
            return
        # Playwright body() is not streaming. Check the browser-observed size
        # and refuse compressed or unknown-size payloads before requesting bytes.
        for _, row in matches:
            row.reason = "BODY_UNAVAILABLE"
        if headers.get("content-encoding", "identity").lower() != "identity":
            return
        length = headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > MAX_JSON_BYTES):
            return
        size = (await response.request.sizes()).get("responseBodySize")
        if size == 0 and length and "transfer-encoding" not in headers:
            # Intercepted Firefox responses can have a zero transfer metric.
            # A bounded identity Content-Length still provides a body limit.
            size = int(length)
        if isinstance(size, int) and size > 0 and length:
            size = max(size, int(length))
        if not isinstance(size, int) or not 0 < size <= MAX_JSON_BYTES or self._bytes + size > 1024 * 1024:
            return
        self._bytes += size
        body = await response.body()
        if len(body) > size:
            return
        try:
            value = json.loads(body, parse_constant=_reject_constant, object_pairs_hook=_unique_fields)
        except (ValueError, RecursionError):
            for _, row in matches:
                row.check(False, "INVALID_JSON")
            return
        for rule, row in matches:
            _compare_json(rule, value, row)

    async def evaluate_dom(self, page, *, ready: bool, deadline: float) -> None:
        if not self.rules or page is None:
            return
        try:
            current = page.url
            if origin_for_url(current) != self.origin:
                return
            parsed = urlsplit(current)
        except (ValueError, AttributeError):
            return
        document = self._document(page)
        if not document or not ready or document in self._barriers:
            return
        self._ready.add(document)
        path = parsed.path or "/"
        fragment = parsed.fragment.partition("?")[0]
        routes = {path, path + "#" + fragment}
        matches = []
        for index, rule in enumerate(self.rules):
            if rule.kind != "dom" or rule.path not in routes:
                continue
            key = (document, index)
            if key not in self._dom and len(self._rows[index]) >= MAX_OBSERVATIONS:
                self._limited.add(index)
                continue
            if key not in self._dom:
                self._dom[key] = _Observation(document, reason="DOM_UNAVAILABLE")
                self._rows[index].append(self._dom[key])
            row = self._dom[key]
            row.outcome, row.reason = "NOT_TESTED", "DOM_UNAVAILABLE"
            matches.append((rule, row))
        if matches and deadline > time.perf_counter():
            try:
                async with asyncio.timeout(min(1, deadline - time.perf_counter())):
                    checks = await page.evaluate(_DOM, [
                        {"selector": rule.selector, "contains": rule.contains} for rule, _ in matches
                    ])
                if page.url != current or self._document(page) != document:
                    return
                for (_, row), result in zip(matches, checks, strict=True):
                    if result in {"MATCHED", "ELEMENT_NOT_VISIBLE", "TEXT_MISMATCH"}:
                        row.check(result == "MATCHED", result)
                    elif result == "INVALID_SELECTOR":
                        row.reason = result
            except Exception:
                return

    async def finish(self, *, deadline: float) -> None:
        if self._context is not None:
            if self._timings:
                self._context.remove_listener("request", self._start)
            self._context.remove_listener("response", self._observe)
            self._context = None
        tasks = tuple(self._pending)
        if tasks:
            try:
                await asyncio.wait(tasks, timeout=max(0, min(1, deadline - time.perf_counter())))
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

    def results(self, *, accessible: bool = True) -> list[dict]:
        output = []
        for index, rule in enumerate(self.rules):
            rows = self._rows[index]
            base = {"id": f"assertion-{index + 1}", "kind": rule.kind, "endpoint": rule.endpoint,
                    "method": rule.method, "observations": len(rows)}
            results = []
            for row in rows:
                result = {"outcome": row.outcome, "reason": row.reason}
                if row.status is not None:
                    result["status"] = row.status
                if row.response_ms is not None:
                    result["response_ms"] = row.response_ms
                    result["timing_source"] = row.timing_source
                if row.document in self._barriers:
                    result.update(outcome="NOT_TESTED", reason=self._barriers[row.document])
                elif (row.document not in self._ready and row.outcome != "NOT_TESTED"
                      and (rule.api or not row.status or 200 <= row.status < 300)):
                    result.update(outcome="NOT_TESTED", reason="APPLICATION_NOT_READY")
                results.append(result)
            if index in self._limited:
                results.append({"outcome": "NOT_TESTED", "reason": "OBSERVATION_LIMIT"})
            # One verified mismatch is decisive. Otherwise every occurrence
            # must be verified before declaring success.
            selected = max(results, key=lambda item: (
                {"FAIL": 2, "NOT_TESTED": 1, "PASS": 0}[item["outcome"]], item.get("response_ms", 0),
            ), default={"outcome": "NOT_TESTED", "reason": "NOT_OBSERVED"})
            if not accessible:
                selected = {"outcome": "NOT_TESTED", "reason": "CONTENT_INACCESSIBLE"}
            output.append({**base, **selected})
        return output
