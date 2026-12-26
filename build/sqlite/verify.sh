#!/bin/sh
set -eu
for dir in /usr/lib /pkg/usr/lib; do
  label=$(echo "$dir" | tr '/' '.')
  so="$dir/libsqlite3.so.0"
  readelf -d "$so" | grep -F '(SONAME)' | grep -F '[libsqlite3.so.0]'
  nm -D --defined-only "$so" | awk '{ print $2, $3 }' | sort > "/tmp/options.$label.abi"
  LD_LIBRARY_PATH="$dir" python3 -IB - "$dir" <<'PY' > "/tmp/options.$label.conf"
import sqlite3, sys
from pathlib import Path
assert sqlite3.sqlite_version == "3.55.0"
assert str(Path(sys.argv[1]) / "libsqlite3.so.3.55.0") in Path("/proc/self/maps").read_text()
con = sqlite3.connect(":memory:")
for row in sorted(con.execute("PRAGMA compile_options")):print(row[0])
con.execute("CREATE VIRTUAL TABLE docs USING fts5(body, prefix='2 3')")
con.execute("INSERT INTO docs VALUES (?)", ("service ready",))
assert con.execute("SELECT highlight(docs, 0, '[', ']') FROM docs WHERE docs MATCH 'serv*'").fetchone() == ("[service] ready",)
con.execute("CREATE VIRTUAL TABLE locations USING rtree(id, x1, x2, y1, y2)")
con.execute("INSERT INTO locations VALUES (1, 0, 1, 0, 1)")
assert con.execute("SELECT id FROM locations WHERE x2 >= 1").fetchall() == [(1,)]
con.commit()
con.execute("DELETE FROM docs")
con.rollback()
assert con.execute("SELECT count(*) FROM docs").fetchone() == (1,)
con.execute("VACUUM")
backup=sqlite3.connect(":memory:")
con.backup(backup)
assert backup.execute("PRAGMA integrity_check").fetchone() == ("ok",)
con.executescript("""
CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO notes VALUES(1, 'database ready');
CREATE VIRTUAL TABLE search USING fts5(body, content='notes', content_rowid='id');
INSERT INTO search(search) VALUES('rebuild');
""")
assert con.execute("SELECT body FROM search WHERE search MATCH 'ready' ORDER BY rank").fetchall() == [('database ready',)]
if sys.argv[1] == "/pkg/usr/lib":
    try:
        con.execute("CREATE VIRTUAL TABLE bad USING fts5(body, content_rowid='id')")
    except sqlite3.OperationalError as exc:
        assert "content_rowid" in str(exc)
    else:
        raise AssertionError("SQLite accepted content_rowid without content")
PY
done
for f in abi conf;do diff -u /tmp/options..usr.lib.$f /tmp/options..pkg.usr.lib.$f; done
wc -l /tmp/options..usr.lib.*
sha256sum /pkg/usr/lib/libsqlite3.so.3.55.0
