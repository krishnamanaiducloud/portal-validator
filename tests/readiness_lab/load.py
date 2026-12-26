"""Bounded, local-only accuracy and durability tests for the packaged service."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import statistics
import sys
import time

from exercise import evaluate, mixed_progress, request, run


LEVELS = (1, 5, 10, 25, 50)
CGROUP = Path("/sys/fs/cgroup")
MIB = 1024 ** 2
MAX_GAP = 15
PHASES = (("load", 24, 60), ("stability", 72, 180))


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save(path, value):
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(value, indent=2) + "\n")
    tmp.replace(path)


def counters(path):
    return {key: int(value) for key, value in (line.split() for line in path.read_text().splitlines())}


def sample():
    current = json.loads(Path("/tmp/admission.json").read_text())
    if time.monotonic() - current.pop("at") > 5:
        raise RuntimeError("admission telemetry stale")
    service = Path("/proc") / str(current.pop("pid"))
    rss = next(line for line in (service / "status").read_text().splitlines() if line.startswith("VmRSS:"))
    current.update(
        service_rss_mib=round(int(rss.split()[1]) / 1024, 2),
        service_fds=len(list((service / "fd").iterdir())),
        memory_mib=round(int((CGROUP / "memory.current").read_text()) / MIB, 2),
        cpu_us=counters(CGROUP / "cpu.stat")["usage_usec"],
        tasks=int((CGROUP / "pids.current").read_text()),
        oom_kills=counters(CGROUP / "memory.events")["oom_kill"],
        zombies=0, browser_children=0, browser_instances=0,
    )
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            name, state = stat.read_text().rsplit(") ", 1)
            current["zombies"] += state.startswith("Z ")
            name = name.partition("(")[2]
            if name.startswith(("chrome", "headless_shell", "node", "chromium")):
                current["browser_children"] += 1
                if name.startswith(("chrome", "headless_shell", "chromium")):
                    args = (stat.parent / "cmdline").read_bytes()
                    current["browser_instances"] += b"--user-data-dir=" in args and b"--type=" not in args
        except (FileNotFoundError, ProcessLookupError):
            pass
    return current


def clean(snapshot):
    return not any(snapshot[key] for key in ("active", "waiting", "browser_children", "zombies", "oom_kills"))


def check_gap(previous, current):
    wall = current[0] - previous[0]
    elapsed = current[1] - previous[1]
    if not 0 <= wall <= MAX_GAP or not 0 <= elapsed <= MAX_GAP or abs(elapsed - wall) > 2:
        raise RuntimeError("clock discontinuity or interrupted sampling")


def schedule(phase_hours, interval):
    """Finite, balanced bursts. No externally supplied hosts or rates."""
    count = phase_hours * 3600 // interval
    if count * interval != phase_hours * 3600 or count % len(LEVELS):
        raise ValueError("The phase must contain a whole number of complete cycles")
    return (LEVELS[index % len(LEVELS)] for index in range(count))


class Workload:
    def __init__(self, mode):
        self.directory = Path("/evidence") / mode
        self.directory.mkdir()
        self.mode = mode
        self.clock = (time.time(), time.monotonic())
        self.start = self.clock
        self.state = dict(mode=mode, started=now(), status="RUNNING", batches=0, cases=0, bad_batches=0,
                          max_sample_gap_s=0, first_idle=sample(), levels={}, phases={})
        self.rows = []

    def heartbeat(self):
        clock = (time.time(), time.monotonic())
        check_gap(self.clock, clock)
        gap = round(clock[1] - self.clock[1], 3)
        self.state["max_sample_gap_s"] = max(self.state["max_sample_gap_s"], gap)
        self.clock = clock

    def publish(self):
        self.state.update(updated=now(), elapsed_s=round(time.monotonic() - self.start[1], 2))
        save(self.directory / "state.json", self.state)

    def batch(self, level, sites):
        self.state["clients"] = level
        self.publish()
        start = time.monotonic()
        first = sample()
        peak = Counter(first)
        memory = []
        active_samples = 0
        with ThreadPoolExecutor(max_workers=level) as pool:
            futures = [pool.submit(run, 8080, i, queue_budget_ms=90000, poll_seconds=0.3) for i in sites]
            pending = set(futures)
            while pending:
                self.heartbeat()
                snapshot = sample()
                peak |= Counter(snapshot)
                memory.append(snapshot["memory_mib"])
                active_samples += 1
                if active_samples % 20 == 0:
                    self.state["current"] = snapshot
                    self.publish()
                _, pending = wait(pending, timeout=0.2)
            rows = [future.result() for future in futures]
        elapsed = time.monotonic() - start
        end = sample()
        for _ in range(25):
            if clean(end):
                break
            time.sleep(0.2)
            end = sample()
        self.heartbeat()
        accuracy = evaluate(rows)
        good = (accuracy["correct"] == accuracy["http_correct"] == accuracy.get("headlines_checked") == len(rows)
                and not accuracy["headline_mismatches"] and not accuracy["progress_mismatches"]
                and not accuracy["access_leaks"] and clean(end) and peak["active"] <= 4)
        durations = sorted(row["elapsed_ms"] for row in rows)
        record = dict(
            phase=self.state["phase"], ended=now(), clients=level, scans=len(rows), passed=good,
            elapsed_s=round(elapsed, 3), scans_per_minute=round(len(rows) * 60 / elapsed, 2),
            median_ms=statistics.median(durations), p95_ms=durations[math.ceil(len(rows) * .95) - 1],
            max_ms=max(durations), mean_memory_mib=round(statistics.mean(memory), 2),
            mean_cpu_percent_one_core=round((end["cpu_us"] - first["cpu_us"]) / elapsed / 1e4, 2),
            peak={key: peak[key] for key in first if key != "cpu_us"}, sampled=active_samples,
            idle=end, accuracy=accuracy,
        )
        if self.mode != "campaign":
            self.rows.extend(rows)
            with (self.directory / "observations.jsonl").open("a") as log:
                for row in rows:
                    log.write(json.dumps(row) + "\n")
        with (self.directory / "batches.jsonl").open("a") as log:
            log.write(json.dumps(record) + "\n")
        key = f"{self.state['phase']}-{level}"
        counts = self.state["levels"].setdefault(key, dict(batches=0, cases=0, correct=0, peak_active=0, peak_waiting=0))
        counts["batches"] += 1
        counts["cases"] += len(rows)
        counts["correct"] += accuracy["correct"]
        counts["peak_active"] = max(counts["peak_active"], peak["active"])
        counts["peak_waiting"] = max(counts["peak_waiting"], peak["waiting"])
        self.state.update(batches=self.state["batches"] + 1, cases=self.state["cases"] + len(rows),
                          current=end, bad_batches=self.state["bad_batches"] + int(not good))
        self.publish()
        if not clean(end) or peak["active"] > 4:
            raise RuntimeError("unclean browser drain, OOM kill or admission limit violation")
        if self.state["bad_batches"] >= 5 and self.mode == "campaign":
            raise RuntimeError("repeated accuracy failures")

    def phase(self, name, hours, interval):
        # Each batch drains before the next one. Never replay missed windows.
        self.state["phase"] = name
        phase = self.state["phases"][name] = dict(started=now(), hours=hours, period_s=interval, completed=False)
        start = time.monotonic()
        for index, level in enumerate(schedule(hours, interval)):
            offset = self.state["cases"]
            self.batch(level, [(offset + j) % 500 for j in range(level)])
            next_start = start + (index + 1) * interval
            if time.monotonic() >= next_start:
                raise RuntimeError("missed workload window")
            while (remaining := next_start - time.monotonic()) > 0:
                time.sleep(min(5, remaining))
                self.heartbeat()
                self.state["current"] = sample()
                if not clean(self.state["current"]):
                    raise RuntimeError("unexpected process outside workload")
                self.publish()
        phase.update(completed=True, ended=now(), elapsed_s=round(time.monotonic() - start, 2))

    def execute(self):
        try:
            if request(8080, "/api/scan-settings")["deployment"]["max_concurrent_scans"] != 4:
                raise RuntimeError("invalid deployment capacity")
            if self.mode == "campaign":
                for phase in PHASES:
                    self.phase(*phase)
            else:
                self.state["phase"] = self.mode
                mixed = mixed_progress(8080)
                save(self.directory / "mixed-progress.json", mixed)
                self.state["mixed_progress_passed"] = mixed["passed"]
                self.state["bad_batches"] += int(not mixed["passed"])
                self.heartbeat()
                for index, level in enumerate(LEVELS):
                    n = 100 if self.mode == "verify" else level
                    self.batch(level, range(index * 100, index * 100 + n))
                self.state["accuracy"] = evaluate(self.rows)
                self.state["distinct_hosts"] = len({row["site"] for row in self.rows})
            self.state["status"] = "FAILED" if self.state["bad_batches"] else "PASSED"
        except Exception as error:
            self.state.update(status="INTERRUPTED", error=type(error).__name__)
            if type(error) is RuntimeError:
                self.state["reason"] = str(error)[:100]
            raise
        finally:
            self.publish()


if __name__ == "__main__":
    import fcntl

    if sys.argv[1:] not in (["smoke"], ["verify"], ["campaign"]):
        raise SystemExit("Choose smoke, verify or campaign")
    with open("/tmp/workload.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        workload = Workload(sys.argv[1])
        workload.execute()
        raise SystemExit(int(workload.state["status"] != "PASSED"))
