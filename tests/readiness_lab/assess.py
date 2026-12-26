"""Independently reconcile a load run's case inventory, telemetry and phase coverage."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics

from exercise import CASES, evaluate
from load import LEVELS, MAX_GAP, PHASES, clean, schedule


def check(condition, message):
    if not condition:
        raise ValueError(message)


def reconcile(directory):
    state = json.loads((directory / "state.json").read_text())
    if state["status"] == "RUNNING":
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(state["updated"])).total_seconds()
        check(0 <= age <= MAX_GAP, "Stale or discontinuous heartbeat. No continuous-run credit.")
        raise ValueError("Still running. No completion credit.")
    check(state["status"] == "PASSED", "Interrupted or failed workload")
    check(state["max_sample_gap_s"] <= MAX_GAP, "Missing time samples")
    batches = [json.loads(line) for line in (directory / "batches.jsonl").read_text().splitlines()]
    check(len(batches) == state["batches"] and state["cases"] == sum(b["scans"] for b in batches),
          "Missing batch records")
    check(all(b["passed"] and clean(b["idle"]) and b["peak"]["active"] <= 4 and b["sampled"] > 0
              and b["accuracy"]["correct"] == b["accuracy"]["http_correct"] == b["scans"]
              and not b["accuracy"]["access_leaks"] and not b["accuracy"].get("progress_mismatches")
              and not b["accuracy"].get("headline_mismatches") for b in batches),
          "Classification, headline, drain or admission error")
    mode = state["mode"]
    check(mode in {"campaign", "smoke", "verify"}, "Unknown workload")
    result = {"mode": mode, "cases": state["cases"], "batches": len(batches),
              "first_idle": state["first_idle"], "last_idle": batches[-1]["idle"]}
    if mode == "campaign":
        plan = []
        check(all(b["accuracy"].get("headlines_checked") == b["scans"] for b in batches),
              "Incomplete campaign headline evidence")
        for phase, hours, period in PHASES:
            plan.extend((phase, clients, clients) for clients in schedule(hours, period))
            info = state["phases"][phase]
            duration = (datetime.fromisoformat(info["ended"]) - datetime.fromisoformat(info["started"])).total_seconds()
            check(info["completed"] and info["hours"] == hours and info["period_s"] == period
                  and info["elapsed_s"] >= hours * 3600 and duration >= hours * 3600 - 1,
                  "Short or incorrectly paced campaign phase")
            for index, batch in enumerate(b for b in batches if b["phase"] == phase):
                since_start = (datetime.fromisoformat(batch["ended"])
                               - datetime.fromisoformat(info["started"])).total_seconds()
                # UTC stamps are truncated to seconds. Monotonic clocks enforce the exact cutoffs at runtime.
                check(index * period - 1 <= since_start <= (index + 1) * period + 1, "Out-of-window batch")
        result["phases"] = state["phases"]
    else:
        plan = [(mode, clients, 100 if mode == "verify" else clients) for clients in LEVELS]
        records = [json.loads(line) for line in (directory / "observations.jsonl").read_text().splitlines()]
        expected_hosts = [i * 100 + j for i, (_, _, count) in enumerate(plan) for j in range(count)]
        check([r["site"] for r in records] == expected_hosts, "Repeated or missing virtual sites")
        for row in records:
            scenario, state_expected, status = CASES[row["site"] % len(CASES)]
            check(row["case"] == scenario and row["actual"] == row["expected"] == state_expected
                  and row["observed_http"] == row["expected_http"] == status,
                  "Independent expectation mismatch")
        check(evaluate(records) == state["accuracy"], "Inconsistent aggregate")
        result["headline_checks"] = "NOT_MEASURED"
        if "mixed_progress_passed" in state:
            mixed = json.loads((directory / "mixed-progress.json").read_text())
            check(mixed["passed"] and state["mixed_progress_passed"]
                  and mixed["legacy_summary"] == {"healthy_routes": 2, "failed_pages": 0}
                  and all(r["headline"]["legacy_match"] for r in records)
                  and state["accuracy"]["headlines_checked"] == len(records), "Incomplete headline evidence")
            result["headline_checks"] = "PASSED"
            result["mixed_progress"] = mixed
        result.update(accuracy=state["accuracy"], counts_by_case=dict(Counter(r["case"] for r in records)))
    check(plan == [(b["phase"], b["clients"], b["scans"]) for b in batches], "Missing workload level")
    result["resources"] = {
        "max_sample_gap_s": state["max_sample_gap_s"],
        "peak_tasks": max(b["peak"]["tasks"] for b in batches),
        "peak_memory_mib": max(b["peak"]["memory_mib"] for b in batches),
        "peak_browser_instances": max(b["peak"]["browser_instances"] for b in batches),
        "drains_checked": len(batches),
        "warm_to_final_idle_rss_delta_mib": round(batches[-1]["idle"]["service_rss_mib"]
                                                  - batches[0]["idle"]["service_rss_mib"], 2),
        "max_idle_service_fds": max(b["idle"]["service_fds"] for b in batches),
    }
    result["performance"] = []
    for name, clients in dict.fromkeys((b["phase"], b["clients"]) for b in batches):
        group = [b for b in batches if (b["phase"], b["clients"]) == (name, clients)]
        result["performance"].append({
            "phase": name, "clients": clients, "batches": len(group), "cases": sum(b["scans"] for b in group),
            "peak_admitted": max(b["peak"]["active"] for b in group),
            "peak_waiting": max(b["peak"]["waiting"] for b in group),
            "peak_browsers": max(b["peak"]["browser_instances"] for b in group),
            "worst_batch_p95_ms": max(b["p95_ms"] for b in group),
            "median_batch_ms": statistics.median(b["median_ms"] for b in group),
            "active_scans_per_minute": round(sum(b["scans"] for b in group) * 60 / sum(b["elapsed_s"] for b in group), 2),
        })
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(reconcile(args.directory), indent=2))
    except (OSError, ValueError, KeyError, IndexError) as exc:
        raise SystemExit(f"Not verified ({exc})")
