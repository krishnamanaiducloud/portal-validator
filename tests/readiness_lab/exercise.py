"""Exercise 120 permitted virtual hosts through the real async scan API.

Only a loopback validator and the synthetic.test Docker lab are addressable.
No site, account or arbitrary target can be supplied to this harness.
"""
import argparse
import json
import math
import statistics
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

CASES = (
    ("static", "PASS", 200), ("hydrated-spa", "PASS", 200), ("json-ui", "PASS", 200),
    ("permanent-redirect", "PASS", 301), ("temporary-redirect", "PASS", 302),
    ("cookie-redirect", "PASS", 302), ("sign-in-401", "RESTRICTED", 401),
    ("forbidden", "RESTRICTED", 403), ("rate-limit", "RESTRICTED", 429),
    ("challenge-200", "RESTRICTED", 200), ("challenge-403", "RESTRICTED", 403),
    ("challenge-503", "RESTRICTED", 503), ("not-found", "FAIL", 404),
    ("server-error", "FAIL", 500), ("soft-404", "FAIL", 200), ("missing-marker", "FAIL", 200),
    ("wrong-json", "FAIL", 200), ("slow-response", "FAIL", 200),
    ("absent-api", "UNKNOWN", 200), ("login-form", "RESTRICTED", 200),
)


def payload(site):
    case = site % 20
    path = "/catalog" if case in (3, 4) else "/session" if case == 5 else "/"
    rules = [{"kind": "http", "path": path, "expected_status": 200}]
    if case in (0, 1, 2, 15):
        rules.append({"kind": "dom", "path": "/", "selector": "h1" if case == 0 else "#ready"})
    if case in (2, 16, 18):
        rules.extend([
            {"kind": "api", "path": "/api/catalog", "expected_status": 200},
            {"kind": "json", "path": "/api/catalog", "json_pointer": "/course/published", "equals": True},
        ])
    if case in (0, 17):
        rules.append({"kind": "response_time", "max_ms": 100 if case == 17 else 5000})
    return {
        "target": f"http://site-{site:03d}.synthetic.test:8080/", "allow_private_networks": True,
        "max_pages": 1, "max_depth": 0, "timeout_ms": 8000, "total_timeout_ms": 30000,
        "max_navigation_actions": 0, "max_discovery_scrolls": 0, "probe_retries": 0,
        "check_links": False, "check_security_headers": False, "check_service_status": False,
        "min_request_interval_ms": 100, "render_settle_ms": 150, "min_observation_ms": 200,
        "network_quiet_ms": 100, "assertions": rules, "auto_allow_read_only_posts": False,
        "auto_allow_session_renewal": False, "session_recovery_attempts": 0,
    }


def request(port, path, data=None):
    assert path.startswith("/api/") or path == "/healthz"
    body = json.dumps(data).encode() if data is not None else None
    with build_opener(ProxyHandler({})).open(Request(
        f"http://127.0.0.1:{port}" + path, data=body, headers={"Content-Type": "application/json"},
    ), timeout=12) as response:
        return json.load(response)


def page_expectation(site):
    """A rendered view can pass its page check even when a separate assertion fails."""
    name, expected, _ = CASES[site % len(CASES)]
    if expected == "RESTRICTED":
        return "BLOCKED"
    if name in {"not-found", "server-error", "soft-404"}:
        return "FAILED"
    return "PASSED"


def headline(job):
    return {key: job.get(key) for key in ("validated", "healthy", "failed", "warnings")}


def valid_progress(observed, limit):
    return (
        all(type(value) is int and 0 <= value <= limit[key] for key, value in observed.items())
        and observed["validated"] == sum(observed[key] for key in ("healthy", "failed", "warnings"))
    )


def check_headline(site, job, report, live):
    page = page_expectation(site)
    goal = dict(healthy=int(page == "PASSED"), failed=int(page == "FAILED"), warnings=0,
                validated=int(page != "BLOCKED"))
    summary = report["summary"]
    counts = summary["page_outcomes"]
    coverage = report["health_metrics"]["validation_coverage"]
    terminal = headline(job)
    valid = (terminal == goal and counts[page] == sum(counts.values()) == 1
             and coverage["validated"] == goal["validated"] and coverage["known_in_scope"] == 1
             and coverage["blocked"] == int(page == "BLOCKED") and coverage["unverified"] == 0)
    legacy = {key: summary.get(key) for key in ("healthy_routes", "failed_pages")}
    # A pre-discovery HTTP failure has page evidence but no inventory row.
    has_rows = bool(report.get("results") or report.get("route_inventory"))
    legacy_match = legacy == {"healthy_routes": goal["healthy"] if has_rows else 0,
                              "failed_pages": goal["failed"] if has_rows else 0}
    return {"expected_page": page, "terminal": terminal, "terminal_match": valid and legacy_match,
            "page_outcomes": counts, "progress_samples": len(live),
            "progress_match": all(valid_progress(sample, goal) for sample in live),
            "legacy_summary": legacy, "legacy_match": legacy_match}


def mixed_progress(port):
    """A reachable landing page, three restricted children and one accessible child."""
    data = {**payload(0), "target": "http://site-000.synthetic.test:8080/mixed",
            "assertions": [], "check_links": True, "max_depth": 1, "max_pages": 6}
    job = request(port, "/api/scans", data)
    cutoff = time.monotonic() + 45
    observations = []
    while time.monotonic() < cutoff:
        snapshot = request(port, job["status_url"])
        if snapshot["report_ready"]:
            break
        counters = headline(snapshot)
        if not observations or observations[-1] != counters:
            observations.append(counters)
        time.sleep(0.05)
    else:
        raise TimeoutError("Mixed-page scan did not finish")
    report = request(port, job["report_url"])
    counts = report["summary"]["page_outcomes"]
    coverage = report["health_metrics"]["validation_coverage"]
    expected = dict(healthy=2, warnings=0, failed=0, validated=2)
    terminal = headline(snapshot)
    legacy = {key: report["summary"].get(key) for key in ("healthy_routes", "failed_pages")}
    valid = (terminal == expected and snapshot["discovered"] == 5 and counts["PASSED"] == 2
             and legacy == {"healthy_routes": 2, "failed_pages": 0}
             and counts["BLOCKED"] == 3 and sum(counts.values()) == 5
             and coverage["validated"] == 2 and coverage["known_in_scope"] == 5
             and coverage["blocked"] == 3 and coverage["percent"] == 40
             and any(row["healthy"] == 1 for row in observations)
             and all(valid_progress(row, expected) for row in observations))
    return {"passed": valid, "progress_transitions": observations, "terminal": terminal,
            "coverage": coverage, "page_outcomes": counts,
            "legacy_summary": legacy}


def run(port, site, *, queue_budget_ms=30000, poll_seconds=0.15):
    name, expected, status = CASES[site % len(CASES)]
    start = time.monotonic()
    record = {"site": site, "case": name, "expected": expected, "expected_http": status}
    try:
        job = request(port, "/api/scans", {**payload(site), "total_timeout_ms": queue_budget_ms})
        live = []
        while time.monotonic() - start < queue_budget_ms / 1000 + 20:
            job_state = request(port, job["status_url"])
            if job_state["report_ready"]:
                break
            if job_state["state"] in {"FAILED", "CANCELLED"}:
                raise RuntimeError("Missing final report")
            live.append(headline(job_state))
            time.sleep(poll_seconds)
        else:
            raise TimeoutError
        report = request(port, job["report_url"])
        assert report["scan_id"] == job["scan_id"]
        metrics = report["health_metrics"]
        access = metrics["content_accessibility"]["status"]
        app = metrics["application_health"]["status"]
        coverage = metrics["validation_coverage"]
        http = report["checks"]["http"].get("history") or [{}]
        assertions = report["assertion_results"]
        outcome = ("RESTRICTED" if access == "BLOCKED" else "FAIL" if app == "UNHEALTHY" else
                   "PASS" if app == "HEALTHY" and access == "ACCESSIBLE" and coverage["validated"] else "UNKNOWN")
        record.update(
            actual=outcome, observed_http=http[0].get("status"), http_chain=http, browser=report["checks"]["browser"],
            application=app, access=access, coverage=coverage, scan_status=report["scan_status"],
            assertions=assertions, observations=report["assertion_summary"], scan_ms=report["scan_timing"]["total_scan_ms"],
            headline=check_headline(site, job_state, report, live),
        )
    except Exception as exc:
        record.update(actual="ERROR", error=type(exc).__name__)
    return {**record, "elapsed_ms": round((time.monotonic() - start) * 1000)}


# Executed in the validator's own cgroup. Incremental counters include browser children.
SAMPLER = """
from pathlib import Path
import time,sys
base=Path('/sys/fs/cgroup')
while True:
    if sys.stdin in __import__('select').select([sys.stdin],[],[],0)[0]: break
    cpu=dict(line.split() for line in (base/'cpu.stat').read_text().splitlines())
    print(time.monotonic(),cpu['usage_usec'],(base/'memory.current').read_text().strip(),
          (base/'pids.current').read_text().strip(),flush=True)
    time.sleep(0.25)
"""


def measure(args, concurrency, sites):
    with subprocess.Popen(["docker", "exec", "-i", args.container, "python", "-c", SAMPLER],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        first = proc.stdout.readline()
        if not first:
            raise RuntimeError("A cgroup v2 sampling environment is required")
        start = time.monotonic()
        try:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                rows = list(pool.map(lambda site: run(args.port, site), sites))
        finally:
            elapsed = time.monotonic() - start
            time.sleep(0.3)
            data, _ = proc.communicate(input="stop\n", timeout=10)
            assert proc.returncode == 0
    samples = [tuple(map(float, row.split())) for row in (first + data).splitlines()]
    (args.out / f"utilization-{concurrency}.txt").write_text(first + data)
    interval_cpu = [(b[1] - a[1]) / (b[0] - a[0]) / 1e4 for a, b in zip(samples, samples[1:])]
    durations = sorted(r["elapsed_ms"] for r in rows)
    summary = {
        "concurrency": concurrency, "samples": len(rows), "elapsed_s": round(elapsed, 2),
        "scans_per_minute": round(len(rows) * 60 / elapsed, 2), "median_ms": statistics.median(durations),
        "p95_ms": durations[math.ceil(len(rows) * .95) - 1], "max_ms": max(durations),
        "mean_cpu_percent_one_core": round((samples[-1][1] - samples[0][1]) / (samples[-1][0] - samples[0][0]) / 1e4, 2),
        "peak_cpu_percent_one_core": round(max(interval_cpu), 2),
        "mean_memory_mib": round(statistics.mean(r[2] for r in samples) / 1048576, 2),
        "peak_memory_mib": round(max(r[2] for r in samples) / 1048576, 2),
        "peak_tasks": int(max(r[3] for r in samples)), "utilization_samples": len(samples),
    }
    return summary, rows


def evaluate(rows):
    matrix = Counter((r["expected"], r["actual"]) for r in rows)
    headlines = [row["headline"] for row in rows if "headline" in row]
    return {
        "total": len(rows), "correct": sum(r["expected"] == r["actual"] for r in rows),
        "errors": sum(r["actual"] == "ERROR" for r in rows),
        "http_correct": sum(r["expected_http"] == r.get("observed_http") for r in rows),
        "true_positive": matrix["FAIL", "FAIL"], "true_negative": matrix["PASS", "PASS"],
        "false_positive": sum(n for (expected, actual), n in matrix.items() if expected != "FAIL" and actual == "FAIL"),
        "false_negative": sum(n for (expected, actual), n in matrix.items() if expected == "FAIL" and actual != "FAIL"),
        "false_successes": sum(n for (expected, actual), n in matrix.items() if expected != "PASS" and actual == "PASS"),
        "access_leaks": sum(r["expected"] == "RESTRICTED" and (
            r.get("coverage", {}).get("validated", 0) > 0 or r.get("application") == "HEALTHY"
            or any(a["outcome"] == "PASS" for a in r.get("assertions", []))) for r in rows),
        "validated_pages": sum(r.get("coverage", {}).get("validated", 0) for r in rows),
        "known_pages": sum(r.get("coverage", {}).get("known_in_scope", 1) for r in rows),
        "assertions": dict(sum((Counter(r.get("observations", {})) for r in rows), Counter())),
        **({"headlines_checked": len(headlines),
            "headline_mismatches": sum(not item["terminal_match"] for item in headlines),
            "progress_polls": sum(item["progress_samples"] for item in headlines),
            "progress_mismatches": sum(not item["progress_match"] for item in headlines)} if headlines else {}),
        "confusion": {f"{a} -> {b}": n for (a, b), n in sorted(matrix.items())},
    }


def process_snapshot(container):
    """Fail the repeatable lab gate when browser children accumulate under PID 1."""
    snippet = """
from pathlib import Path
import json
paths = Path('/proc').glob('[0-9]*/stat')
zombies = 0
for f in paths:
    try:
        zombies += f.read_text().rsplit(') ', 1)[1].startswith('Z ')
    except FileNotFoundError:
        pass
print(json.dumps({'pid1': Path('/proc/1/comm').read_text().strip(), 'zombies': zombies,
                  'pids': int(Path('/sys/fs/cgroup/pids.current').read_text()),
                  'memory_events': Path('/sys/fs/cgroup/memory.events').read_text().splitlines()}))
"""
    return json.loads(subprocess.check_output(["docker", "exec", container, "python", "-c", snippet], text=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18294)
    parser.add_argument("--container", default="pv-readiness-bench")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    assert request(args.port, "/healthz")["status"] == "ok"
    assert request(args.port, "/api/scan-settings")["deployment"]["max_concurrent_scans"] >= 4
    before = process_snapshot(args.container)
    (args.out / "before.json").write_text(json.dumps(before))
    rows, performance = [], []
    for concurrency, sites in ([(4, range(20))] if args.pilot else
                               [(1, range(40)), (2, range(40, 80)), (4, range(80, 120))]):
        summary, observations = measure(args, concurrency, sites)
        print(json.dumps(summary), flush=True)
        performance.append(summary)
        rows.extend(observations)
        (args.out / "observations.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    results = {"accuracy": evaluate(rows), "performance": performance}
    (args.out / "metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results["accuracy"]), flush=True)
    time.sleep(2)
    after = process_snapshot(args.container)
    (args.out / "after.json").write_text(json.dumps(after))
    if before["zombies"] or after["zombies"] or "oom_kill 0" not in after["memory_events"]:
        raise SystemExit("Unexpected process or memory pressure after browser workload")
    if (results["accuracy"]["correct"] != len(rows) or results["accuracy"]["access_leaks"]
            or results["accuracy"].get("headline_mismatches") or results["accuracy"].get("progress_mismatches")
            or results["accuracy"]["http_correct"] != len(rows)):
        raise SystemExit(1)
