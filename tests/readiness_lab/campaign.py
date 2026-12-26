"""Persist a fail-closed verdict before, during and after the detached endurance run."""
from pathlib import Path
import signal

from assess import reconcile
from load import Workload, now, save


def run(workload):
    destination = workload.directory / "assessment.json"
    # SIGKILL, Docker service loss and a host power cut cannot run a finally block.
    # A stale heartbeat with this marker never counts as a successful run.
    save(destination, {"verdict": "INCOMPLETE", "started": workload.state["started"]})
    try:
        workload.execute()
        report = reconcile(workload.directory)
        save(destination, {"verdict": "PASSED", "assessed_at": now(), "report": report})
    except BaseException as error:
        status = workload.state.get("status")
        interrupted = status in {"RUNNING", "INTERRUPTED"}
        save(destination, {"verdict": "INTERRUPTED" if interrupted else "FAILED",
                           "assessed_at": now(), "workload_status": status,
                           "error_type": type(error).__name__})
        raise


def interrupted(signum, frame):
    raise InterruptedError("Endurance run interrupted")


if __name__ == "__main__":
    import fcntl

    with Path("/tmp/workload.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGHUP, interrupted)
        run(Workload("campaign"))
