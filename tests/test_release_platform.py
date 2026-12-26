"""Regression checks for native secrets, network policy and ARM staging."""
import json
import re

import pytest

from build.arm64 import AMD_BASE, AMD_FIXED, ROOT, SQLITE_BASE, SQLITE_FIXED, prepare, render


def test_arm64_pins_and_original_runtime_security_controls(tmp_path):
    recipe = render()
    assert recipe.count("/linux-arm64/") == 2 and "/linux64/" not in recipe
    assert "== 183" in recipe and "sh compile.sh && sh verify.sh" in recipe
    assert SQLITE_BASE in recipe and SQLITE_FIXED in recipe
    assert AMD_BASE not in recipe and AMD_FIXED not in recipe
    assert "apk --no-network --keys-dir /input/keys add" in recipe
    assert "--allow-untrusted" not in recipe and "--no-check-certificate" not in recipe
    assert "USER 10001:10001" in recipe and '"--no-proxy-headers"' in recipe
    assert "assert b.version == '159.0.8154.112'" in recipe
    assert "Final runtime Chromium launch and page render verified" in recipe
    last_stage = recipe.rsplit("\nFROM ", 1)[1]
    assert last_stage.startswith("arm64-candidate AS arm64-verified\n")
    assert "p.chromium.launch(headless=True)" in last_stage and "page = b.new_page()" in last_stage
    with pytest.raises(ValueError):
        prepare(tmp_path / "build", tmp_path / "missing")


def test_secure_defaults_and_exact_local_oci_manifest_agree():
    chart = ROOT / "charts" / "portal-validator"
    values = (chart / "values.yaml").read_text()
    config = json.loads((chart / "values.schema.json").read_text())
    assert {"dashboard", "monitoring", "networkPolicy"}.issubset(config["required"])
    deployment = (chart / "templates/deployment.yaml").read_text()
    openshift = (ROOT / "openshift/deployment.yaml").read_text()
    policy = (chart / "templates/networkpolicy.yaml").read_text()
    assert "allowTo: []" in values and "allowFrom: []" in values
    assert "- Egress" in policy and "- Ingress" in policy
    assert "kind: Route" not in openshift
    assert "persistentVolumeClaim:" in deployment and "monitoring.existingClaim" in deployment
    digest = re.search(r"digest: (sha256:[a-f0-9]{64})", values).group(1)
    for manifest in (openshift, (chart / "Chart.yaml").read_text()):
        assert f"@{digest}" in manifest
    for workload in (deployment, openshift):
        for field in ("PORTAL_VALIDATOR_SECURE_MODE", "PORTAL_VALIDATOR_USERS_FILE", "defaultMode: 0440",
                      "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false",
                      "automountServiceAccountToken: false", "--no-proxy-headers", "--no-access-log"):
            assert field in workload
    for path in (ROOT / "Dockerfile", ROOT / "Dockerfile-debug", ROOT / "tests/release_image_smoke.py"):
        text = path.read_text()
        assert '"--no-proxy-headers"' in text and "--forwarded-allow-ips=*" not in text
