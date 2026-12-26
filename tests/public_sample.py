"""One optional read of each listed public landing page.

The input must be reviewed by the operator. Do not provide authenticated or
non-public targets. No credentials, retries, redirects, crawling, or site load
tests. Neither a robots policy nor an HTTP 200 establishes application health.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import re
import time
from collections import Counter
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from urllib.robotparser import RobotFileParser

from app.probes import _Endpoint, _get, _address
from app.security import resolve_and_validate


def root_policy(reply):
    if reply.classification == "CHALLENGE_REQUIRED":
        return "restricted", None
    if reply.status == 404:
        return "absent_404", 2
    if reply.status != 200 or not reply.complete:
        return "unavailable", None
    try:
        rules = reply.body.decode("utf-8-sig").splitlines()
    except UnicodeError:
        return "invalid", None
    if any(re.search(r"<(?:!doctype|html|body)\b", line, re.I) for line in rules):
        return "invalid", None
    agent = "Portal-Validator"
    rp = RobotFileParser()
    rp.parse(rules)
    if not rp.can_fetch(agent, "/"):
        return "excluded", None
    # Python versions differ on wildcard anchors and repeated groups. Also
    # conservatively reject any matching root disallow, even with an allow.
    applicable = grouped = False
    delay = 2
    for line in rules:
        key, _, value = line.partition("#")[0].partition(":")
        key, value = key.strip().lower(), value.strip().lower()
        if key == "user-agent":
            applicable = (applicable and grouped) or value in ("*", agent.lower())
            grouped = True
        elif key and applicable:
            grouped = False
            if key == "disallow" and value and value.rstrip("$").replace("*", "") in ("", "/"):
                return "excluded", None
            if key in ("request-rate", "visit-time"):
                return "limited", None
            if key == "crawl-delay":
                if not re.fullmatch(r"\d{1,2}(\.\d+)?", value) or float(value) > 10:
                    return "limited", None
                delay = max(delay, float(value))
    return "allowed", delay


def title_signal(reply, expected):
    if reply.status != 200 or reply.classification != "SUCCESS":
        return "UNTESTED"
    title = re.search(rb"<title\b[^>]*>([^<]{1,768})</title\s*>", reply.body, flags=re.I)
    if not title:
        return "UNAVAILABLE"
    value = unescape(title[1].decode("utf-8", "replace")).casefold()
    if re.search(r"access denied|error|captcha|just a moment|sign[ -]?in|verify you|not found|log[ -]?in|blocked", value):
        return "INCONCLUSIVE"
    return "MATCH" if expected.casefold() in value else "INCONCLUSIVE"


async def check(row, *, require_current_policy=False):
    host, category, brand = row
    if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", host) or not brand:
        raise ValueError("Expected a reviewed public hostname and title marker")
    result = {"host": host, "category": category, "expected_title_fragment": brand,
              "started_at": datetime.now(timezone.utc).isoformat(), "health": "UNKNOWN",
              "root_attempted": False, "title": "UNTESTED"}

    async def fetch(path):
        async with asyncio.timeout(10):
            addresses = await resolve_and_validate(host, False)
            return await _get(_Endpoint.parse("https://" + host + path), _address(addresses, 0), time.perf_counter()+10)

    try:
        rules = await fetch("/robots.txt")
        policy, delay = root_policy(rules)
        result.update(robots_http=rules.status, policy=policy)
        if delay is None or (require_current_policy and policy != "allowed"):
            return result
        await asyncio.sleep(delay)
        result.update(root_attempted=True)
        start = time.perf_counter()
        page = await fetch("/")
        result.update(status=page.status, classification=page.classification,
                      elapsed_ms=round((time.perf_counter()-start)*1000),
                      title=title_signal(page, brand))
    except Exception as exc:
        result["error_type"] = type(exc).__name__
    return result


async def sample(args):
    with args.reviewed.open(encoding="utf-8") as stream:
        rows = list(csv.reader(stream))
    if len({row[0] for row in rows}) != len(rows):
        raise ValueError("Duplicate site")
    # Never retry a site on resume, including policy-only observations.
    prior = [json.loads(line) for line in args.out.read_text().splitlines()] if args.out.exists() else []
    done = {row["host"] for row in prior}
    rows = [row for row in rows if row[0] not in done]
    with args.out.open("a") as out:
        for offset in range(0, len(rows), 3):
            if sum("status" in item for item in prior) >= args.limit:
                break
            for result in await asyncio.gather(*(check(row) for row in rows[offset:offset+3])):
                print(json.dumps(result), file=out, flush=True)
                prior.append(result)
    print(json.dumps({"policies":len(prior), "http":dict(Counter(r.get("status") for r in prior)),
                      "titles":dict(Counter(r["title"] for r in prior))}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reviewed", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=110)
    asyncio.run(sample(parser.parse_args()))
