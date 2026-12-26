"""Backport pinned upstream FTS5 fixes to the 3.55.0 release amalgamation."""
from hashlib import sha256
from pathlib import Path
import re

# CVE-2026-154741 builds on 152923. The 154740 patch also addresses 154742.
# Include upstream FTS5 sources and the VDBE pointer fix, excluding tests and Fossil metadata.
path = Path("sqlite3.c")
source = path.read_bytes()
if sha256(source).hexdigest() != "d16663a4682aed21b2e595c68d94758b94c1efba655636093cf18f12b4c1df5a":
    raise SystemExit("Unrecognized SQLite 3.55.0 amalgamation")
sql = source.decode("utf-8")
for advisory, expected in [(152923, 1), (154741, 3), (154740, 3), (154739, 5),
                           ("follow-recursive-fts5-content-table", 2),
                           ("follow-fts5-content-rowid-check", 1),
                           ("follow-result-value-no-pointer", 1),
                           ("follow-fts5-aux-cursor-eof-recheck", 1),
                           ('token-eof', 2),
                           ('index-colset', 1),
                           ('merge-64', 3),
                           ('index-overread', 1),
                           ('vocab-uaf', 2)]:
    patch = Path(f"../{advisory}.patch").read_text(encoding="utf-8")
    applied = 0
    for change in patch.split("diff --git ")[1:]:
        if not re.match(r"a/(?:ext/fts5/[^/]+\.[ch]|src/vdbeapi\.c) ", change):
            continue
        for hunk in change.split("\n@@ -")[1:]:
            header, _, body = hunk.partition("\n")
            lines = body.splitlines(keepends=True)
            before = "".join(line[1:] for line in lines if line.startswith((" ", "-")))
            after = "".join(line[1:] for line in lines if line.startswith((" ", "+")))
            if advisory == "merge-64":
                # The release amalgamation makes internal FTS5 symbols static
                # and comments out the include for the inlined internal header.
                def amalgamate(s):
                    s = s.replace('#include "fts5Int.h"', '/* #include "fts5Int.h" */')
                    return re.sub(r"^(int|void) sqlite3Fts5Buffer", r"static \1 sqlite3Fts5Buffer", s, flags=re.M)
                before, after = map(amalgamate, (before, after))
            if not before or sql.count(before) != 1:
                raise SystemExit(f"SQLite {advisory} context mismatch at {header}")
            sql = sql.replace(before, after, 1)
            applied += 1
    if applied != expected:
        raise SystemExit(f"SQLite {advisory} expected {expected} C hunks, found {applied}")
# A follow-up to the typed-cursor patch restores the end-of-scan guard.
# Check the composed source, since intermediate guards can disappear.
for guard in ("|| CsrFlagTest(pCsr, FTS5CSR_EOF)", "pOut->flags &= ~(MEM_Term|MEM_Subtype);",
              "recursively defined fts5 content table"):
    if guard not in sql:
        raise SystemExit(f"Missing SQLite runtime check: {guard}")
patched = sql.encode("utf-8")
if sha256(patched).hexdigest() != "275a4b1c37442fef207b63d4bd67a38c2efdbafb1dd86cd03bf618dc0d4d3c4c":
    raise SystemExit("Patched SQLite checksum mismatch")
path.write_bytes(patched)
