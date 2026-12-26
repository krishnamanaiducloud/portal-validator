"""Build unsigned WebExtension inputs without contacting a store or modifying a profile."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1] / "companion"
FILES = ("popup.html", "popup.css", "popup.js", "handoff.js")
TARGETS = ("chromium", "firefox", "safari")


def package(output: Path, target: str) -> Path:
    if target not in TARGETS or output.resolve().is_relative_to(ROOT):
        raise ValueError("Select a supported target and an output directory outside the companion source")
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    if target == "firefox":
        manifest["browser_specific_settings"] = {"gecko": {
            "id": "portal-validator@local.invalid",
            "strict_min_version": "142.0",
            "data_collection_permissions": {"required": ["none"]},
        }}
        # Firefox can invoke the same toolbar action via this user gesture.
        manifest["commands"] = {"_execute_action": {"suggested_key": {"default": "Alt+Shift+P"}}}
    directory = output / target
    directory.mkdir(exist_ok=False, parents=True)
    (directory / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    for file in FILES:
        (directory / file).write_bytes((ROOT / file).read_bytes())
    with ZipFile(output / f"{target}.zip", "x", compression=ZIP_DEFLATED) as bundle:
        for file in ("manifest.json", *FILES):
            # Fixed member timestamps and file modes for reproducible local inputs.
            item = ZipInfo(file)
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            bundle.writestr(item, (directory / file).read_bytes(), compress_type=ZIP_DEFLATED)
    return directory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--target", choices=(*TARGETS, "all"), default="all")
    args = parser.parse_args()
    for family in TARGETS if args.target == "all" else (args.target,):
        print(package(args.output, family))
