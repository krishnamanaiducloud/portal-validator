"""Coordinate independent checks and calculate health only from observed evidence."""
from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from urllib.parse import urlsplit

from app.monitoring import MonitoringProfile
from app.accessibility import summarize_accessibility
from app.assertions import AssertionObserver
from app.probes import check_health_endpoint, run_probes
from app.response_classification import classify_response


def untested(reason):
    return {"outcome": "NOT_TESTED", "reason": reason, "attempts": 0, "elapsed_ms": 0}


class ScanChecks:
    def __init__(self, req, profile: MonitoringProfile | None = None):
        self.req = req
        self.browser_identity = {}
        self.profile = profile
        self.assertions = AssertionObserver(req.assertions, req.target) if req.assertions else None
        self.assertions_finished = False
        self.values = {name: untested("NOT_STARTED") for name in ("dns", "tcp", "tls", "http", "service_status")}
        self.values["health_endpoint"] = untested("NOT_STARTED" if profile and profile.health_url else "NOT_CONFIGURED")

    async def finish_assertions(self, deadline):
        if self.assertions is not None and not self.assertions_finished:
            self.assertions_finished = True
            await self.assertions.finish(deadline=deadline)

    async def _infrastructure(self, deadline):
        req = self.req
        try:
            self.values.update(await run_probes(
                req.target, allow_private=req.allow_private_networks,
                timeout_ms=req.probe_timeout_ms, retries=req.probe_retries,
                min_interval_ms=req.min_request_interval_ms, max_redirects=min(20, req.max_redirects),
                allowed_hosts=tuple(req.portal_hosts), check_status=req.check_service_status,
                status_url=self.profile.status_url if self.profile else None, deadline=deadline, progress=self.values,
            ))
        except Exception:
            # Never put exception text, credentials or response content into a check.
            for name in ("dns", "tcp", "tls", "http", "service_status"):
                if self.values[name].get("reason") == "NOT_STARTED":
                    self.values[name] = {"outcome": "ERROR", "reason": "PROBE_ERROR"}

    async def _endpoint(self, deadline):
        try:
            self.values["health_endpoint"] = await check_health_endpoint(
                self.profile.health_url, headers=self.profile.headers, allow_private=self.req.allow_private_networks,
                timeout_ms=self.req.probe_timeout_ms, deadline=deadline, min_interval_ms=self.req.min_request_interval_ms,
            )
        except Exception:
            self.values["health_endpoint"] = {"outcome": "ERROR", "reason": "PROBE_ERROR"}

    @asynccontextmanager
    async def running(self, deadline, cancel_event):
        """A browser gate can end early. Keep independent probes inside the same admission slot and deadline."""
        tasks = [asyncio.create_task(self._infrastructure(deadline))]
        if self.profile and self.profile.health_url:
            tasks.append(asyncio.create_task(self._endpoint(deadline)))
        cancelled = asyncio.create_task(cancel_event.wait()) if cancel_event is not None else None
        try:
            yield
        finally:
            try:
                pending = set(tasks)
                while pending and not (cancelled and cancelled.done()) and not asyncio.current_task().cancelling():
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        break
                    done, _ = await asyncio.wait(
                        pending | ({cancelled} if cancelled else set()), timeout=remaining,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    pending -= done
            finally:
                if cancelled:
                    tasks.append(cancelled)
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

    def attach(self, report: dict) -> dict:
        req, checks = self.req, self.values
        config = report.setdefault("scan_configuration", {})
        config.update(req.model_dump(include={
            "browser_engine", "probe_timeout_ms", "probe_retries", "min_request_interval_ms", "check_service_status",
        }))
        config["monitoring_profile_configured"] = bool(self.profile)
        config.update(browser_product=req.browser_product or req.browser_engine, browser_fallback=req.browser_fallback)
        start = report.get("start_page") or {}
        reason = start.get("page_outcome_reason")
        summary = report["summary"]
        counts = summary["page_outcomes"]
        for row in [*report.get("route_inventory", []), *report.get("results", []), start]:
            if isinstance(row.get("status"), int):
                row["http_classification"] = (
                    "CHALLENGE_REQUIRED" if row.get("page_outcome_reason") == "CHALLENGE_REQUIRED"
                    else classify_response(row["status"], {})
                )
        first = next(iter(report.get("results", [])), start)
        status = first.get("status")
        checks["browser"] = {
            "identity": self.browser_identity,
            "engine": req.browser_engine, "status": status,
            "classification": first.get("http_classification"), "reason": first.get("page_outcome_reason"),
            "outcome": {"PASSED": "PASS", "WARNING": "PASS", "FAILED": "FAIL",
                        "BLOCKED": "BLOCKED"}.get(first.get("page_outcome"), "NOT_TESTED"),
        }
        if checks["browser"]["outcome"] == "BLOCKED" and checks["browser"]["classification"] == "SUCCESS":
            # A login wall may be a valid 200 document. The browser did not see the requested view.
            checks["browser"]["classification"] = "ACCESS_RESTRICTED"
        if not report.get("scan_timing", {}).get("browser_contexts"):
            checks["browser"]["outcome"] = "ERROR" if reason == "BROWSER_UNAVAILABLE" else "NOT_TESTED"
        elif reason in {"NETWORK_ERROR", "NAVIGATION_ERROR", "TLS_ERROR", "DNS_ERROR"}:
            checks["browser"]["outcome"] = "ERROR"
        applicable = ["dns", "tcp", "http"]
        if urlsplit(req.target).scheme == "https":
            applicable.append("tls")
        passed = sum(checks[name]["outcome"] == "PASS" for name in applicable)
        failed = sum(checks[name]["outcome"] == "FAIL" for name in applicable)
        accessible = counts["PASSED"] + counts["WARNING"]
        blocked = counts["BLOCKED"]
        endpoint = checks["health_endpoint"]["outcome"]
        # Transport errors, HTTP denials, and unknown content cannot speak for
        # the application. A tested HTTP error or render failure can.
        app_failures = sum(
            row.get("page_outcome") == "FAILED" and (
                row.get("status") is not None or row.get("application_ready") is True
            ) for row in (report.get("route_inventory") or [start])
        )
        verified = accessible + app_failures
        assertions = self.assertions.results(accessible=bool(verified)) if self.assertions else []
        assertion_counts = {
            key: sum(row["outcome"] == key for row in assertions) for key in ("PASS", "FAIL", "NOT_TESTED")
        }
        if assertions:
            report["assertion_results"] = assertions
            report["assertion_summary"] = assertion_counts
            config["assertion_count"] = len(assertions)
            if assertion_counts["NOT_TESTED"] and report.get("scan_status") == "COMPLETED":
                report["scan_status"] = report["outcome"] = "PARTIAL"
                summary.update(scan_completeness="PARTIAL", coverage_complete=False, scan_status="PARTIAL")
                report["coverage"]["scan_completeness"] = "PARTIAL"
        unverified = counts["UNVERIFIED"] + counts["FAILED"] - app_failures + len(report.get("unattempted_start_urls", []))
        known = verified + blocked + unverified
        application = (
            "UNHEALTHY" if app_failures or endpoint == "FAIL" or assertion_counts["FAIL"] else
            "UNKNOWN" if assertion_counts["NOT_TESTED"] else
            "DEGRADED" if counts["WARNING"] else
            "HEALTHY" if accessible or endpoint == "PASS" else "UNKNOWN"
        )
        dimensions = {
            "connectivity": {
                "status": "REACHABLE" if passed == len(applicable) else "FAILURE" if failed else "UNKNOWN",
                "passed": passed, "failed": failed, "applicable": len(applicable),
            },
            "application_health": {
                "status": application, "scope": "TESTED_EVIDENCE_ONLY",
                "passed_pages": counts["PASSED"], "warning_pages": counts["WARNING"],
                "failed_pages": app_failures, "health_endpoint": endpoint,
            },
            "content_accessibility": {
                "status": "PARTIAL" if accessible and (blocked or unverified or counts["FAILED"]) else
                          "ACCESSIBLE" if accessible else "BLOCKED" if blocked else "UNKNOWN",
                "accessible": accessible, "blocked": blocked, "unverified": unverified,
            },
            "validation_coverage": {
                "validated": verified, "known_in_scope": known,
                "percent": round(100 * verified / known, 2) if known else None,
                "blocked": blocked, "unverified": unverified, "total_site_coverage": "UNKNOWN",
            },
        }
        checks["application"] = {
            "outcome": {"HEALTHY": "PASS", "DEGRADED": "WARNING", "UNHEALTHY": "FAIL"}.get(application, "NOT_TESTED"),
            "evaluated_pages": accessible + app_failures, "health_endpoint": endpoint,
        }
        report["checks_completed_at"] = datetime.now(UTC).isoformat(timespec="seconds")
        report["checks"] = checks
        report["health_metrics"] = dimensions
        if req.check_accessibility:
            report["accessibility_summary"] = summarize_accessibility(report.get("results", []))
        return report
