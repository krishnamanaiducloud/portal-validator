"""Enforce the reviewed build matrix and retired image denylist in CI."""
import json
from pathlib import Path


def test_release_inputs_exclude_retired_browser_runtime():
    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "security/release-images.json").read_text())
    files = sorted(root.glob("Dockerfile*"))
    assert [f.name for f in files] == policy["allowed_build_files"] == ["Dockerfile", "Dockerfile-debug"]
    assert policy["production_browser"] == "chromium"
    assert policy["excluded"] and policy["excluded"][0]["raw_grype_critical"] == 52
    for folder in ("openshift", "charts", ".github/workflows", "scripts"):
        files.extend(p for p in (root / folder).rglob("*") if p.suffix in {".yaml", ".yml", ".tpl", ".sh"})
    for path in files:
        contents = path.read_text(encoding="utf-8")
        for item in policy["excluded"]:
            for forbidden in (item["image"], item["image_id"], item["base_digest"],
                              "mcr.microsoft.com/playwright", "Dockerfile-engines"):
                assert forbidden not in contents, path
