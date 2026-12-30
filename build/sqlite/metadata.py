"""Record upstream version, applied patch IDs, supplier and library SHA for the local APK."""
import hashlib
import json
from pathlib import Path

root = Path("/pkg")
version = "3.55.0_p2-r0"
library = "usr/lib/libsqlite3.so.3.55.0"
sha = hashlib.sha256((root / library).read_bytes()).hexdigest()
assert sha == "3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b", sha
source = "https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz"
patches = {
    "CVE-2026-152923": "3504ed01978e059f6cdc1610d91e6ce77b59cd2b",
    "CVE-2026-154741": "028c36f0c9d947aae67fe00aa37b7464c6596d7a",
    "CVE-2026-154740, CVE-2026-154742": "2e21a28e8d6f579abceae3e995797a866e83356e",
    "CVE-2026-154739": "2f98790dd224128726c92a5771334d50fbab5f3a",
    "follow-recursive-fts5-content-table": "ef6e3bae4ef5aa837eb6a0eee60c2a570c1bfe78",
    "follow-fts5-content-rowid-check": "f9cbbafe7690782bd10369169e0576fbdc771180",
    "follow-result-value-no-pointer": "64d79a5962b8ab0dbc77526a41efdc3002c740b6",
    "follow-fts5-aux-cursor-eof-recheck": "ba0c2b9d4a8f3a74f72b5b6ba05bfc3b711740ed",
    "end-of-input": "16f67c7617d001c700c2d21720dd835aeca9239c",
    "index-colset": "a15b130777d681d6c5c4667282cc16cc1190ae36",
    "merge-64": "152da2a6123ffc311ffdf24a843fe0f3360a43c0",
    "index-overread": "9191c5ff8636ffec6551f95038c2975f102153c0",
    "vocab-uaf": "e11b6757431909b93c13ba7b7787669251cf0a35",
}
metadata = {
    "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
    "name": "sqlite-libs-" + version,
    "documentNamespace": "urn:uuid:41f34070-d90c-430c-b633-5666c4facf72",
    "creationInfo": {"created": "2026-12-23T00:00:00Z", "creators": ["Tool: sqlite-local-backport-2"]},
    "documentDescribes": ["SPDXRef-SQLiteLocal"],
    "packages": [
        {"SPDXID": "SPDXRef-SQLiteLocal", "name":"sqlite-libs", "versionInfo": version,
         "supplier": "Organization: Local downstream build", "downloadLocation": "NOASSERTION",
         "licenseDeclared": "blessing", "filesAnalyzed": False,
         "sourceInfo": "Downstream patch 2 on SQLite 3.55.0. " + ". ".join(k + " https://github.com/sqlite/sqlite/commit/" + v for k,v in patches.items()),
         "comment": library + " sha256:" + sha},
        {"SPDXID": "SPDXRef-Upstream", "name": "sqlite", "versionInfo":"3.55.0",
         "downloadLocation": source, "licenseDeclared": "blessing", "filesAnalyzed": False,
         "checksums": [{"algorithm":"SHA256","checksumValue":hashlib.sha256(Path('sqlite.tgz').read_bytes()).hexdigest()}]},
    ],
    "relationships": [{"spdxElementId":"SPDXRef-SQLiteLocal","relationshipType":"GENERATED_FROM","relatedSpdxElement":"SPDXRef-Upstream"}],
}
folder = root / "var/lib/db/sbom"
folder.mkdir(parents=True,exist_ok=True)
(folder / f"sqlite-libs-{version}.spdx.json").write_text(json.dumps(metadata, indent=2) + "\n")
