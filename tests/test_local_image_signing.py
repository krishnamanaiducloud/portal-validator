import json
import shutil
import subprocess

import pytest

from scripts.sign_local_images import sha256, sign, verify


@pytest.mark.skipif(not shutil.which("openssl"), reason="OpenSSL required for offline signing")
def test_detached_manifest_and_evidence_verification(tmp_path):
    image = tmp_path / "prod"
    image.mkdir()
    (tmp_path / "source-hashes.json").write_text("{}")
    (image / "inventory.cdx.json").write_text("{}")
    manifest = image / "manifest.json"
    manifest.write_text(json.dumps({"schemaVersion": 2, "config": {"digest": "test"}, "layers": [{}]}))
    identity = "sha256:" + sha256(manifest)
    (image / "metadata.json").write_text(json.dumps({
        "containerimage.digest": identity,
        "buildx.build.provenance": {"materials": [{"uri": "test"}], "buildType": "fixture"},
    }))
    (image / "image-id.txt").write_text(identity)
    fingerprint = sign(tmp_path, ["prod"])
    verify(tmp_path, ["prod"], fingerprint)
    assert not list(tmp_path.rglob("*.key"))
    with pytest.raises(ValueError):
        verify(tmp_path, ["prod"], "0" * 64)
    with pytest.raises(ValueError):
        sign(tmp_path, ["prod"])
    (image / "inventory.cdx.json").write_text('{"changed":true}')
    with pytest.raises(ValueError):
        verify(tmp_path, ["prod"], fingerprint)
    manifest.write_text("{}")
    with pytest.raises(subprocess.CalledProcessError):
        verify(tmp_path, ["prod"], fingerprint)
