import os
import sqlite3

import pytest

from app.synthetics import History
from scripts.monitor_history import copy_history, digest


def test_live_wal_snapshot_and_restore_preserve_committed_records(tmp_path):
    live = tmp_path / "live.db"
    history = History(live)
    backup = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"
    with history.connection() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("INSERT INTO samples VALUES(1,'mon',1,'DOWN','{}')")
        db.execute("INSERT INTO incidents VALUES(1,'mon','AVAILABILITY',1,NULL)")
        db.execute("INSERT INTO leases VALUES('mon',NULL,150)")
        db.commit()
        db.execute("INSERT INTO samples VALUES(2,'mon',2,'UP','{}')")
        report = copy_history(live, backup)
    assert report["records"] == {"samples": 1, "incidents": 1, "leases": 1}
    assert report["sha256"] == digest(backup)
    if os.name == "posix":
        assert backup.stat().st_mode & 0o777 == 0o600
    recovery = copy_history(backup, restored, restore_sha256=report["sha256"])
    assert recovery["records"] == report["records"]
    with History(restored).connection() as db:
        assert db.execute("SELECT state FROM samples").fetchone()[0] == "DOWN"
        assert db.execute("SELECT resolved FROM incidents").fetchone()[0] is None
    with pytest.raises(ValueError):
        copy_history(live, restored)


def test_no_publish_for_wrong_checksum_stale_sidecar_or_wrong_database(tmp_path):
    live, target = tmp_path / "live.db", tmp_path / "target.db"
    History(live)
    with pytest.raises(ValueError):
        copy_history(live, target, restore_sha256="0" * 64)
    assert not target.exists()
    stale = tmp_path / "target.db-wal"
    stale.touch()
    with pytest.raises(ValueError):
        copy_history(live, target)
    assert not target.exists()
    with sqlite3.connect(live) as db:
        db.execute("CREATE TABLE unexpected(data TEXT)")
    with pytest.raises(ValueError):
        copy_history(live, tmp_path / "invalid.db")
    assert not (tmp_path / "invalid.db").exists()
