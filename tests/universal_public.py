"""Reconcile the approved historical public sample, optionally rechecking eligible roots.

Run from the repository root with PYTHONPATH=. and python tests/universal_public.py.
There are no network requests unless --recheck-reviewed or --dns-only is supplied. Output directories
must be new so a failed or interrupted observation cannot silently become a retry.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import statistics
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from public_sample import check

from app.probes import OFFICIAL_STATUS, _Budget, _service_status
from app.response_classification import classify_response
from app.security import DestinationError, resolve_and_validate

REFERENCE_SHA256 = "debeeb55a6c18f90e1529b4e79d64153bdc3e3b9cacbfc484dc4b69510392eb0"
# In addition to refusing previous challenges, keep explicit operator exclusions.
EXCLUDED = {"www.apple.com", "www.ebay.com", "www.target.com"}


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def baseline(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError("The reviewed baseline must be byte-for-byte identical")
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    selected = [r for r in rows if r.get("status") and r.get("policy") == "allowed"]
    if len(selected) != 101 or len(set(r["host"] for r in selected)) != 101:
        raise ValueError("Expected exactly 101 reviewed sites")
    return selected


def replay(row):
    # The earlier evidence contains the classification but no raw body or headers.
    # Do not manufacture a challenge header to force agreement with that result.
    old = row["classification"]
    code_only = classify_response(row["status"], {})
    if old == "CHALLENGE_REQUIRED":
        result = "CHALLENGE_EVIDENCE_UNAVAILABLE"
    else:
        result = "MATCH" if code_only == old else "DIFFERENT"
    return {"host": row["host"], "prior_status": row["status"], "prior_classification": old,
            "prior_title": row["title"], "code_only": code_only, "replay": result}


async def probe(row):
    reason = None
    if row["host"] in EXCLUDED:
        reason = "operator_exclusion"
    elif row["classification"] not in {"SUCCESS", "REDIRECT_PERMANENT", "REDIRECT_TEMPORARY"}:
        reason = "prior_access_restriction"
    if reason:
        return {"host": row["host"], "category": row["category"], "policy": reason,
                "health": "UNKNOWN", "root_attempted": False, "title": "UNTESTED"}
    return await check((row["host"], row["category"], row["expected_title_fragment"]),
                       require_current_policy=True)


async def dns_check(host):
    start = time.perf_counter()
    result = {"host": host, "started": timestamp(), "application_health": "UNKNOWN"}
    try:
        async with asyncio.timeout(5):
            addresses = await resolve_and_validate(host, False)
        result.update(public_address_count=len(addresses), outcome="RESOLVED" if addresses else "NO_ADDRESS")
    except (OSError, DestinationError, TimeoutError) as exc:
        result.update(outcome="NO_VERIFIED_ADDRESS", error_type=type(exc).__name__)
    result["elapsed_ms"] = round(1000 * (time.perf_counter() - start))
    return result


async def dns_pass(previous, destination):
    results = []
    with (destination / "sites.jsonl").open("x", encoding="utf-8") as stream:
        for row in previous:
            observation = await dns_check(row["host"])
            print(json.dumps(observation), file=stream, flush=True)
            results.append(observation)
            await asyncio.sleep(.25)
    save(destination / "summary.json", {
        "mode": "public_dns_only", "cohort": len(previous), "started": results[0]["started"],
        "finished": timestamp(), "outcomes": dict(Counter(r["outcome"] for r in results)),
        "reference_sha256": REFERENCE_SHA256, "application_requests": 0,
        "application_pages_verified": 0})
    save(destination / "udemy-dns.json", await dns_check("udemy.com"))


def summary(previous, current):
    if [r["host"] for r in previous] != [r["host"] for r in current]:
        raise ValueError("Each historical host must have exactly one result in order")
    if any(r["health"] != "UNKNOWN" for r in current):
        raise ValueError("Public HTTP observations cannot establish application health")
    pairs = [(a, b) for a, b in zip(previous, current) if "status" in b]
    timings = sorted(b["elapsed_ms"] for a, b in pairs)
    count = len(pairs)
    return {
        "cohort": len(previous),
        "replay": dict(Counter(replay(r)["replay"] for r in previous)),
        "policies": dict(Counter(r.get("policy", "not_received") for r in current)),
        "root_attempted": sum(r["root_attempted"] for r in current),
        "responses": count,
        "root_response_percent": round(100 * count / len(previous), 2),
        "http": dict(Counter(b["status"] for a, b in pairs)),
        "classification": dict(Counter(b["classification"] for a, b in pairs)),
        "title": dict(Counter(r["title"] for r in current)),
        "response_categories": dict(Counter(b["category"] for a, b in pairs)),
        "status_unchanged": sum(a["status"] == b["status"] for a, b in pairs),
        "classification_unchanged": sum(a["classification"] == b["classification"] for a, b in pairs),
        "title_unchanged": sum(a["title"] == b["title"] for a, b in pairs),
        "changed_observations": [
            {"host": a["host"], "changed": {
                k: [a[k], b[k]] for k in ("status", "classification", "title") if a[k] != b[k]}}
            for a, b in pairs if any(a[k] != b[k] for k in ("status", "classification", "title"))],
        "root_p50_ms": statistics.median(timings) if count else None,
        "root_p95_ms": timings[(95 * count + 99) // 100 - 1] if count else None,
        "application_health": {"UNKNOWN": len(previous)},
        "application_pages_verified": 0,
    }


def save(file, rows):
    with file.open("x", encoding="utf-8") as stream:
        json.dump(rows, stream, indent=2)
        stream.write("\n")


async def run(args):
    previous = baseline(args.baseline)
    args.out.mkdir(exist_ok=False, parents=True)
    if args.dns_only:
        await dns_pass(previous, args.out)
        return
    with (args.out / "offline.jsonl").open("x", encoding="utf-8") as stream:
        for row in previous:
            print(json.dumps(replay(row)), file=stream)
    if not args.recheck_reviewed:
        return
    start = timestamp()
    current = []
    with (args.out / "observations.jsonl").open("x", encoding="utf-8") as stream:
        for i in range(0, len(previous), 3):
            group = await asyncio.gather(*(probe(row) for row in previous[i:i+3]))
            for row in group:
                current.append(row)
                print(json.dumps(row), file=stream, flush=True)
    report = summary(previous, current)
    report.update(started=start, finished=timestamp(), reference_sha256=REFERENCE_SHA256)
    save(args.out / "summary.json", report)
    print(json.dumps(report), flush=True)
    if args.provider_status:
        # Only the provider's designated feed, never the protected application.
        source = OFFICIAL_STATUS["udemy.com"]
        result = await _service_status(source, _Budget(8, time.perf_counter() + 8, 0, 250))
        save(args.out / "udemy-status.json", {
            "at": timestamp(), "url": source, "provider_status": result,
            "application_requests": 0, "application_health": "UNKNOWN"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--recheck-reviewed", action="store_true",
                      help="One live pass over eligible public roots after operator review")
    mode.add_argument("--dns-only", action="store_true",
                      help="Resolve the 101 hosts and udemy.com without contacting a web endpoint")
    parser.add_argument("--provider-status", action="store_true",
                        help="Include the official public service feed during a live run")
    options = parser.parse_args()
    if options.provider_status and not options.recheck_reviewed:
        parser.error("--provider-status requires --recheck-reviewed")
    asyncio.run(run(options))
