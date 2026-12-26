"""Back up a running synthetic monitor or restore a verified snapshot to a fresh file."""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile


_COLUMNS = {
    "leases": ("series", "owner", "until"),
    "samples": ("seq", "series", "finished", "state", "body"),
    "incidents": ("seq", "series", "kind", "opened", "resolved"),
}


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _check(db: sqlite3.Connection) -> dict[str, int]:
    db.execute("PRAGMA trusted_schema=OFF")
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("Invalid SQLite database")
    tables = {name for (name,) in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
    if tables != _COLUMNS.keys() or db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type NOT IN ('table','index')"
    ).fetchone():
        raise ValueError("Unexpected database objects")
    for table, expected in _COLUMNS.items():
        if tuple(row[1] for row in db.execute(f"PRAGMA table_info({table})")) != expected:
            raise ValueError("History schema mismatch")
    return {name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0] for name in _COLUMNS}


def _occupied(path: Path, *, include_main: bool) -> bool:
    return any(os.path.lexists(str(path) + suffix)
               for suffix in (("",) if include_main else ()) + ("-wal", "-shm", "-journal"))


def copy_history(source: Path, destination: Path, *, restore_sha256: str | None = None) -> dict:
    """Use an online SQLite snapshot and never overwrite a target or a stale sidecar."""
    if source.is_symlink() or not source.is_file() or _occupied(destination, include_main=True):
        raise ValueError("Use a regular source and a fresh destination")
    if restore_sha256 is not None and (
        _occupied(source, include_main=False) or digest(source) != restore_sha256
    ):
        raise ValueError("Invalid restore snapshot")
    parent = destination.parent
    # A private temporary directory on the target filesystem allows atomic
    # publication with hard-link no-clobber semantics, including on failure.
    with tempfile.TemporaryDirectory(dir=parent) as scratch:
        partial = Path(scratch) / "monitors.db"
        partial.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(source.absolute().as_uri() + "?mode=ro", uri=True)) as live:
            with closing(sqlite3.connect(partial)) as snapshot:
                live.backup(snapshot, pages=128, sleep=0.05)
                snapshot.execute("PRAGMA journal_mode=DELETE")
                counts = _check(snapshot)
        if restore_sha256 is not None and (
            _occupied(source, include_main=False) or digest(source) != restore_sha256
        ):
            raise ValueError("Snapshot changed during restore")
        if _occupied(destination, include_main=True):
            raise ValueError("Destination occupied")
        with partial.open("rb") as handle:
            os.fsync(handle.fileno())
        fingerprint = digest(partial)
        os.link(partial, destination)
        if os.name == "posix":
            descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    return {"operation": "backup" if restore_sha256 is None else "restore",
            "sha256": fingerprint, "integrity": "ok", "records": counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="operation")
    for operation in ("backup", "restore"):
        command = commands.add_parser(operation)
        command.add_argument("source", type=Path)
        command.add_argument("destination", type=Path)
        if operation == "restore":
            command.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(copy_history(args.source, args.destination, restore_sha256=getattr(args, "sha256", None))))
    except (ValueError, OSError, sqlite3.Error):
        parser.exit(1, "History copy failed. Check schema, integrity, checksum, permissions and destination.\n")


if __name__ == "__main__":
    main()
