"""No signing key, network or platform driver is needed to verify WebExtension inputs."""
import json
from zipfile import ZipFile

import pytest

from scripts.package_companion import FILES, ROOT, TARGETS, package


@pytest.mark.parametrize("target", TARGETS)
def test_package_contains_only_runtime_files(tmp_path, target):
    directory = package(tmp_path / "first", target)
    package(tmp_path / "second", target)
    archive = tmp_path / "first" / f"{target}.zip"
    assert archive.read_bytes() == (tmp_path / "second" / f"{target}.zip").read_bytes()
    with ZipFile(archive) as z:
        assert set(z.namelist()) == {"manifest.json", *FILES}
        for item in FILES:
            assert z.read(item) == (directory / item).read_bytes() == (ROOT / item).read_bytes()
        m = json.loads(z.read("manifest.json"))
        assert m["permissions"] == ["activeTab", "scripting", "storage"]
        assert not {"host_permissions", "background", "content_scripts", "externally_connectable"} & m.keys()
        assert m["action"]["default_popup"] == "popup.html"
        if target == "firefox":
            assert m["browser_specific_settings"]["gecko"]["data_collection_permissions"] == {"required": ["none"]}
            assert "_execute_action" in m["commands"]
        else:
            assert "browser_specific_settings" not in m
    with pytest.raises(FileExistsError):
        package(tmp_path / "first", target)


def test_package_rejects_foreign_targets_and_in_place_paths(tmp_path):
    with pytest.raises(ValueError):
        package(tmp_path, "../unknown")
    with pytest.raises(ValueError):
        package(ROOT, "firefox")
