"""Test a live schedule, outage and restricted-access recovery on private fixtures."""
import json
import os
from pathlib import Path
import subprocess
import time

from exercise import request


def exercise(port, evidence):
    state = Path("/tmp/pv-ready/scenario/state")
    wanted = ["UP", "DOWN", "DOWN", "RESTRICTED", "RESTRICTED", "UP", "UP"]
    assert state.is_file()
    latest = request(port, "/api/monitors/training?limit=7")["last_finished"]
    try:
        for index, expected in enumerate(wanted):
            state.write_text("up" if expected == "UP" else expected.lower())
            deadline = time.monotonic() + 55
            while time.monotonic() < deadline:
                report = request(port, "/api/monitors/training?limit=7")
                if report["history"] and report["last_finished"] != latest:
                    break
                time.sleep(0.5)
            else:
                raise TimeoutError("No new scheduled observation")
            latest = report["last_finished"]
            assert report["status"] == expected, (expected, report["status"])
            incidents = {entry["kind"] for entry in report["incidents"] if not entry["resolved"]}
            assert ("AVAILABILITY" in incidents) == (2 <= index <= 5)
            assert ("COVERAGE" in incidents) == (4 <= index <= 5)
            print(index + 1, expected, sorted(incidents), flush=True)
        assert report["summary"]["availability_percent"] == 60
        assert report["summary"]["coverage_percent"] == 71.43
        assert len(report["incidents"]) == 2
        assert all(i["resolved"] for i in report["incidents"])
        evidence.write_text(json.dumps(report, indent=2))
        subprocess.run(["docker", "restart", "pv-ready-monitor"], check=True)
        for _ in range(30):
            try:
                after = request(port, "/api/monitors/training?limit=7")
                break
            except OSError:
                time.sleep(0.5)
        else:
            raise TimeoutError("Validator did not restart")
        assert after["history"] == report["history"]
        assert after["incidents"] == report["incidents"]
        print("History, incident state and next scheduled time survived restart.", flush=True)
    finally:
        state.write_text("up")


if __name__ == "__main__":
    exercise(18295, Path(os.environ["MONITOR_EVIDENCE"]))
