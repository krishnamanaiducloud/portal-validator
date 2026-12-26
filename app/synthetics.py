"""Operator-configured read-only synthetic scans and bounded local history."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import sqlite3
import time
import uuid
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from app.assertions import AssertionList
from app.browser_engines import BrowserProduct
from app.discovery import unsafe_discovery_url
from app.security import validate_http_url


class Monitor(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    name: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")
    target: str = Field(min_length=8, max_length=2048, repr=False)
    interval_seconds: int = Field(300, ge=15, le=86400)
    timeout_seconds: int = Field(30, ge=5, le=120)
    open_after: int = Field(3, ge=1, le=20)
    recover_after: int = Field(2, ge=1, le=20)
    retention: int = Field(1000, ge=20, le=10000)
    monitoring_profile: str | None = Field(None, max_length=64, repr=False)
    allow_private_networks: bool = False
    browser_product: BrowserProduct | None = None
    assertions: AssertionList = Field(default_factory=list, repr=False)

    @property
    def series(self):
        # A configuration change must not inherit another target's availability.
        # The normal report serializer excludes DOM and JSON expectations.
        # Include them only in the local series digest so edits reset the window.
        identity = self.model_dump(exclude={"assertions", "browser_product"})
        if self.browser_product:
            identity["browser_product"] = self.browser_product
        identity["rules"] = [{key: getattr(rule, key) for key in rule.model_fields_set}
                             for rule in self.assertions]
        fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        return f"{self.name}.{fingerprint}"

    def request(self, model):
        validate_http_url(self.target)
        if (urlsplit(self.target).scheme not in ("http", "https") or any(c in self.target for c in "?#")
                or unsafe_discovery_url(self.target)):
            raise ValueError("Unsafe synthetic target")
        return model(
            target=self.target, monitoring_profile=self.monitoring_profile, assertions=self.assertions,
            browser_product=self.browser_product,
            allow_private_networks=self.allow_private_networks, check_links=False, max_pages=1, max_depth=0,
            check_service_status=False, max_navigation_actions=0, max_discovery_scrolls=0,
            check_security_headers=False, auto_allow_read_only_posts=False, auto_allow_session_renewal=False,
            min_request_interval_ms=500, probe_retries=0, session_recovery_attempts=0,
            total_timeout_ms=self.timeout_seconds * 1000, timeout_ms=self.timeout_seconds * 1000,
        )


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, UTC).isoformat(timespec="seconds")


def sample(report):
    """Store only aggregate outcomes and approved assertion metadata. No raw responses."""
    metrics, checks = report["health_metrics"], report["checks"]
    app = metrics["application_health"]["status"]
    access = metrics["content_accessibility"]["status"]
    coverage = metrics["validation_coverage"]
    if access == "BLOCKED" or checks["browser"].get("outcome") == "BLOCKED":
        state = "RESTRICTED"
    elif app == "UNHEALTHY":
        state = "DOWN"
    elif report.get("summary", {}).get("api_requests_challenged"):
        state = "RESTRICTED"
    elif metrics["connectivity"]["status"] == "FAILURE" and not coverage["validated"]:
        state = "UNREACHABLE"
    elif (not coverage["validated"] or access != "ACCESSIBLE" or app == "UNKNOWN"
          or report.get("scan_status") != "COMPLETED" or report.get("assertion_summary", {}).get("NOT_TESTED")
          or (checks["health_endpoint"].get("outcome") != "PASS"
              and checks["health_endpoint"].get("reason") != "NOT_CONFIGURED")):
        state = "UNKNOWN"
    elif app in {"HEALTHY", "DEGRADED"}:
        state = "UP" if app == "HEALTHY" else "DEGRADED"
    else:
        state = "UNKNOWN"
    endpoints = [{
        "id": "document", "kind": "document", "outcome": checks["browser"]["outcome"],
        "status": checks["browser"].get("status"),
    }]
    endpoint = checks["health_endpoint"]
    if endpoint.get("reason") != "NOT_CONFIGURED":
        endpoints.append({"id": "health", "kind": "health", "outcome": endpoint["outcome"],
                          "status": endpoint.get("status"), "response_ms": endpoint.get("elapsed_ms")})
    for index, row in enumerate(report.get("assertion_results", []), 1):
        endpoints.append({"id": f"assertion-{index}", **{
            k: row[k] for k in ("kind", "endpoint", "method", "status", "outcome", "reason", "response_ms")
            if k in row
        }})
    return {"state": state, "connectivity": metrics["connectivity"]["status"], "application": app,
            "access": access, "endpoints": endpoints}


def summarize(rows):
    counts = Counter(row["state"] for row in rows)
    observed = sum(counts[k] for k in ("UP", "DEGRADED", "DOWN", "UNREACHABLE"))
    available = counts["UP"] + counts["DEGRADED"]
    return {"samples": len(rows), "observed": observed, "counts": dict(counts),
            "availability_percent": round(100 * available / observed, 2) if observed else None,
            "coverage_percent": round(100 * observed / len(rows), 2) if rows else None}


class History:
    """One transaction per sample. An expiring lease coordinates local worker processes."""
    def __init__(self, path):
        self.path = str(path)
        self.owner = uuid.uuid4().hex
        if not Path(path).is_absolute() or Path(path).is_symlink():
            raise ValueError("Use an absolute history path in a private writable directory")
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        with self.connection() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS leases(series TEXT PRIMARY KEY, owner TEXT, until REAL);
            CREATE TABLE IF NOT EXISTS samples(
                seq INTEGER PRIMARY KEY, series TEXT, finished REAL, state TEXT, body TEXT);
            CREATE INDEX IF NOT EXISTS by_series ON samples(series,seq DESC);
            CREATE TABLE IF NOT EXISTS incidents(
                seq INTEGER PRIMARY KEY, series TEXT, kind TEXT, opened REAL, resolved REAL);
            CREATE INDEX IF NOT EXISTS by_incident ON incidents(series,seq DESC);
            """)

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    def reserve(self, spec, now):
        with self.connection() as db:
            changed = db.execute("""
            INSERT INTO leases(series,owner,until) VALUES(?,?,?)
            ON CONFLICT(series) DO UPDATE SET owner=excluded.owner, until=excluded.until
            WHERE leases.until <= ?""",
                (spec.series, self.owner, now + spec.timeout_seconds + 30, now))
            return bool(changed.rowcount)

    def record(self, spec, now, observation):
        series = spec.series
        state = observation["state"]
        with self.connection() as db:
            updated = db.execute("UPDATE leases SET until=?,owner=NULL WHERE series=? AND owner=?",
                                 (now + spec.interval_seconds, series, self.owner))
            if not updated.rowcount:
                return False
            db.execute("INSERT INTO samples(series,finished,state,body) VALUES(?,?,?,?)",
                       (series, now, state, json.dumps(observation, allow_nan=False)))
            recent = [r[0] for r in db.execute(
                "SELECT state FROM samples WHERE series=? ORDER BY seq DESC LIMIT ?",
                (series, max(spec.open_after, spec.recover_after)))]
            # A blocked observation cannot close an outage. Coverage can recover
            # even if the first conclusive result is a verified application failure.
            for kind, bad, good in (
                ("AVAILABILITY", {"DOWN", "UNREACHABLE"}, {"UP", "DEGRADED"}),
                ("COVERAGE", {"RESTRICTED", "UNKNOWN"}, {"UP", "DEGRADED", "DOWN", "UNREACHABLE"}),
            ):
                active = db.execute("SELECT seq FROM incidents WHERE series=? AND kind=? AND resolved IS NULL",
                                    (series, kind)).fetchone()
                if not active and len(recent) >= spec.open_after and set(recent[:spec.open_after]) <= bad:
                    db.execute("INSERT INTO incidents(series,kind,opened) VALUES(?,?,?)", (series, kind, now))
                elif active and len(recent) >= spec.recover_after and set(recent[:spec.recover_after]) <= good:
                    db.execute("UPDATE incidents SET resolved=? WHERE seq=?", (now, active["seq"]))
            db.execute("""DELETE FROM samples WHERE series=? AND seq IN
                (SELECT seq FROM samples WHERE series=? ORDER BY seq DESC LIMIT -1 OFFSET ?)""",
                (series, series, spec.retention))
            db.execute("""DELETE FROM incidents WHERE series=? AND resolved IS NOT NULL AND seq IN
                (SELECT seq FROM incidents WHERE series=? ORDER BY seq DESC LIMIT -1 OFFSET ?)""",
                (series, series, spec.retention))
        return True

    def report(self, spec, limit):
        series = spec.series
        with self.connection() as db:
            db.execute("BEGIN")
            rows = db.execute(
                "SELECT state,finished,body FROM samples WHERE series=? ORDER BY seq DESC LIMIT ?",
                (series, limit)).fetchall()
            incidents = [{"kind": r["kind"], "opened": timestamp(r["opened"]),
                          "resolved": timestamp(r["resolved"]) if r["resolved"] is not None else None}
                         for r in db.execute("""SELECT kind,opened,resolved FROM incidents WHERE series=?
                             ORDER BY resolved IS NULL DESC,seq DESC LIMIT 100""", (series,))]
        history = [{"finished": timestamp(row["finished"]), **json.loads(row["body"])} for row in rows]
        endpoints = defaultdict(list)
        for item in history:
            for endpoint in item["endpoints"]:
                endpoints[endpoint["id"]].append(endpoint)
        totals = []
        for group in endpoints.values():
            passed = sum(row["outcome"] == "PASS" for row in group)
            tested = passed + sum(row["outcome"] == "FAIL" for row in group)
            totals.append({"latest": group[0], "tested": tested, "passed": passed,
                           "untested": len(rows) - tested,
                           "pass_percent": round(100 * passed / tested, 2) if tested else None})
        stale = bool(rows and time.time() - rows[0]["finished"] > 2 * spec.interval_seconds + spec.timeout_seconds)
        return {"name": spec.name, "interval_seconds": spec.interval_seconds,
                "status": "STALE" if stale else rows[0]["state"] if rows else "PENDING",
                "last_finished": history[0]["finished"] if rows else None,
                "summary": summarize(rows), "incidents": incidents, "endpoints": totals, "history": history}


class SyntheticService:
    def __init__(self, specs, model, scan, validate_profile, db):
        self.monitors = {spec.name: spec for spec in specs}
        if not 1 <= len(specs) <= 50 or len(specs) != len(self.monitors):
            raise ValueError("Specify between one and fifty uniquely named monitors")
        self.scan = scan
        self.requests = {spec.name: spec.request(model) for spec in specs}
        for request in self.requests.values():
            validate_profile(request)
        self.history = History(db)
        self.tasks = []

    @classmethod
    def from_environment(cls, model, scan, validate_profile):
        filename = os.getenv("SYNTHETIC_MONITORS_FILE")
        if not filename:
            return None
        try:
            with open(filename, "rb") as stream:
                data = stream.read(1_048_577)
            if len(data) > 1_048_576:
                raise ValueError
            specs = TypeAdapter(list[Monitor]).validate_json(data)
            return cls(specs, model, scan, validate_profile, os.environ["SYNTHETIC_HISTORY_DB"])
        except Exception:
            raise RuntimeError("Invalid synthetic monitor configuration or unavailable history database") from None

    async def tick(self, spec):
        if not await asyncio.to_thread(self.history.reserve, spec, time.time()):
            return False
        started = time.monotonic()
        try:
            async with asyncio.timeout(spec.timeout_seconds + 5):
                result = sample(await self.scan(self.requests[spec.name]))
        except Exception:
            # Local scanner/configuration failures provide no target verdict.
            result = {"state": "UNKNOWN", "reason": "MONITOR_ERROR", "endpoints": []}
        result["duration_ms"] = round((time.monotonic() - started) * 1000)
        return await asyncio.to_thread(self.history.record, spec, time.time(), result)

    async def _loop(self, spec):
        while True:
            wait = min(spec.interval_seconds, 15)
            try:
                if await self.tick(spec):
                    wait = spec.interval_seconds
            except (OSError, sqlite3.Error, ValueError):
                logging.getLogger(__name__).error("Synthetic history unavailable for %s", spec.name)
            await asyncio.sleep(wait)

    async def start(self):
        self.tasks = [asyncio.create_task(self._loop(spec)) for spec in self.monitors.values()]

    async def stop(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)

    async def detail(self, name, limit=100):
        return await asyncio.to_thread(self.history.report, self.monitors[name], limit)

    async def overview(self):
        result = []
        for name in self.monitors:
            data = await self.detail(name)
            data.pop("history")
            data.pop("endpoints")
            data["incidents"] = [row for row in data["incidents"] if not row["resolved"]]
            result.append(data)
        return result
