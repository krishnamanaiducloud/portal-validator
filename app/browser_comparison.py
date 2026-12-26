"""Compare retained jobs without ever revisiting a site or replaying credentials."""
from __future__ import annotations

import hmac
import json
import secrets
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

_SCOPE_KEY = secrets.token_bytes(32)


class BrowserComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_ids: list[UUID] = Field(min_length=2, max_length=8)

    @field_validator("scan_ids")
    @classmethod
    def distinct(cls, ids):
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate scan")
        return ids


def comparison_scope(request):
    """A process-private equality key. Never expose it through job snapshots."""
    # Compare the original typed values. Public serializers mask credentials
    # and omit assertion expectations, which would create spurious matches.
    def encode(item):
        if isinstance(item, SecretStr):
            return item.get_secret_value()
        if isinstance(item, BaseModel):
            return dict(item)
        raise TypeError("Unexpected scan configuration type")

    values = {key: value for key, value in request
              if key not in {"browser_engine", "browser_product", "browser_fallback"}}
    body = json.dumps(values, sort_keys=True, default=encode, separators=(",", ":")).encode()
    return hmac.digest(_SCOPE_KEY, body, "sha256")


def _summarize(report):
    checks = report.get("checks", {})
    browser = checks.get("browser", {})
    identity = browser.get("identity", {})
    metrics = report.get("health_metrics", {})
    access = metrics.get("content_accessibility", {})
    coverage = metrics.get("validation_coverage", {})
    app = metrics.get("application_health", {})
    first = next(iter(report.get("results", [])), {})
    assertions = report.get("assertion_results", [])
    status = browser.get("status")
    verified = coverage.get("validated", 0)
    restricted = (coverage.get("blocked") or access.get("blocked") or browser.get("outcome") == "BLOCKED"
                  or browser.get("classification") in {"CHALLENGE_REQUIRED", "AUTHENTICATION_REQUIRED",
                                                        "FORBIDDEN", "RATE_LIMITED", "ACCESS_RESTRICTED"}
                  or status in (401, 403, 429) or report.get("summary", {}).get("api_requests_challenged"))
    if restricted:
        result = "RESTRICTED"
    elif not identity.get("actual") or browser.get("outcome") in ("ERROR", "NOT_TESTED", None):
        result = "UNTESTED"
    elif not verified:
        result = "UNTESTED"
    elif app.get("failed_pages") or any(a["outcome"] == "FAIL" for a in assertions):
        result = "FAIL"
    elif (access.get("status") != "ACCESSIBLE" or coverage.get("unverified")
          or report.get("scan_status") != "COMPLETED" or app.get("status") not in ("HEALTHY", "DEGRADED")
          or any(a["outcome"] == "NOT_TESTED" for a in assertions)):
        result = "INCOMPLETE"
    else:
        result = "WARNING" if app["status"] == "DEGRADED" else "PASS"
    return {
        "requested": report.get("scan_configuration", {}).get("browser_product"),
        "browser": identity.get("actual"), "engine": identity.get("rendering_engine"),
        "version": identity.get("version"), "fallback": bool(identity.get("fallback")),
        "result": result, "http": status, "validated": verified, "known": coverage.get("known_in_scope"),
        "health_endpoint": checks.get("health_endpoint", {}).get("outcome", "NOT_TESTED"),
        "failed_pages": app.get("failed_pages", 0),
        "blocked": coverage.get("blocked"), "unverified": coverage.get("unverified"),
        "failed_assertions": [i for i, a in enumerate(assertions, 1) if a["outcome"] == "FAIL"],
        "failed_dom_assertions": [i for i, a in enumerate(assertions, 1)
                                  if a["outcome"] == "FAIL" and a.get("kind") == "dom"],
        "first_view_ms": first.get("load_ms") if first.get("application_ready") and not restricted else None,
        "accessibility_findings": report.get("accessibility_summary", {}).get("findings"),
    }


def compare_reports(reports):
    rows = [_summarize(report) for report in reports]
    tested = [r for r in rows if r["result"] in ("PASS", "WARNING", "FAIL")]
    failed = [r for r in tested if r["result"] == "FAIL"]
    products = {r["browser"] for r in tested}
    # Compare evidence only when all intended views are known to coincide.
    same_page = all(r["known"] == r["validated"] == 1 for r in tested)
    destinations = [next(iter(r.get("results", ())), {}).get("final_url") for r in reports]
    if any(r["result"] == "RESTRICTED" for r in rows):
        finding = "ACCESS_RESTRICTION"
    elif any(r["health_endpoint"] == "FAIL" for r in rows):
        finding = "HEALTH_ENDPOINT_FAILURE"
    elif len(products) < 2 or len(tested) != len(rows):
        finding = "INSUFFICIENT_EVIDENCE"
    elif not same_page:
        finding = "MULTI_VIEW_SUMMARY"
    elif not all(url and "REDACTED" not in url for url in destinations):
        finding = "INSUFFICIENT_EVIDENCE"
    elif len(set(destinations)) > 1 or len({r["http"] for r in tested}) > 1:
        finding = "RESPONSE_VARIATION"
    elif len(failed) == len(tested):
        matched = (failed[0]["http"] == 404 or (failed[0]["http"] or 0) >= 500 or
                   set.intersection(*(set(r["failed_assertions"]) for r in failed)))
        finding = "SHARED_FAILURE" if matched else "FAILURES_REQUIRE_REVIEW"
    elif failed:
        # Differences can also come from changing servers, sessions and time.
        # A 5xx or timeout alone is never evidence of rendering incompatibility.
        dom = all(r["failed_dom_assertions"] and r["failed_assertions"] == r["failed_dom_assertions"]
                  and not r["failed_pages"] and 200 <= (r["http"] or 0) < 300 for r in failed)
        consistent = all(len({r["result"] == "FAIL" for r in tested if r["browser"] == p}) == 1
                         for p in products)
        finding = "POSSIBLE_COMPATIBILITY" if dom and consistent else "FAILURES_REQUIRE_REVIEW"
    else:
        finding = "NO_FAILURE_OBSERVED"
    return {"finding": finding, "distinct_tested_browsers": len(products), "runs": rows}
