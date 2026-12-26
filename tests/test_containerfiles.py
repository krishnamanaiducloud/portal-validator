"""Structural guards against retaining build tools or duplicated browser layers."""

from pathlib import Path


REPO = Path(__file__).resolve().parents[1]


def test_runtime_copies_matching_venv_and_browser_without_copy_up():
    dockerfile = (REPO / "Dockerfile").read_text()
    runtime = dockerfile.split("FROM runtime-packages-fixed\n", 1)[1]
    assert "COPY --from=driver --chown=10001:10001 /app/.venv /app/.venv" in runtime
    assert "COPY --from=browser --chown=0:0 /ms-playwright /ms-playwright" in runtime
    assert "chmod -R" not in runtime
    assert "chgrp -R" not in runtime
    assert "Final runtime Chromium launch and page render verified" in runtime
    assert "command -v certutil" in runtime
    assert "USER 10001:10001" in runtime
    assert 'ENTRYPOINT ["/app/container-entrypoint.sh"]' in runtime
    assert "command -v tini" in runtime
    assert 'exec tini -- "$@"' in (REPO / "container-entrypoint.sh").read_text()


def test_runtime_uses_signed_bounded_apk_transaction_and_debug_adds_only_delta():
    dockerfile = (REPO / "Dockerfile").read_text()
    debugfile = (REPO / "Dockerfile-debug").read_text()
    assert "@sha256:" in dockerfile
    assert "timeout 120 apk --repositories-file /tmp/runtime-repositories" in dockerfile
    assert "--cache-dir /var/cache/apk --cache-max-age 0 --timeout 60 --no-progress add" in dockerfile
    assert "portal-validator-runtime-apks-${TARGETARCH}" in dockerfile
    assert "portal-validator-builder-apks-${TARGETARCH}" in dockerfile
    assert "portal-validator-debug-apks-${TARGETARCH}" in debugfile
    assert "--allow-untrusted" not in dockerfile
    assert "--no-check-certificate" not in dockerfile
    assert "apk upgrade" not in dockerfile
    assert "'glibc-2.44>=2.44-r38'" in dockerfile
    for containerfile in (dockerfile, debugfile):
        assert "/usr/lib/apk/db/installed" in containerfile
        assert 'apk version -t "$glibc_version" 2.44-r38' in containerfile
        assert "apk info --exists" not in containerfile
    assert "FROM ${PRODUCTION_IMAGE}" in debugfile
    assert "COPY --from" not in debugfile
    assert "timeout 120 env SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt" in debugfile
    assert "python -m pip uninstall -y pip setuptools" in debugfile
    assert "USER 10001:10001" in debugfile


def test_final_runtime_records_exact_source_identity_after_copy_and_before_non_root():
    from app.version import VALIDATOR_VERSION

    runtime = (REPO / "Dockerfile").read_text().split("FROM runtime-packages-fixed\n", 1)[1]
    assert 'ARG VCS_REF=""' in runtime
    assert 'ARG BUILD_TIMESTAMP=""' in runtime
    assert f'org.opencontainers.image.version="{VALIDATOR_VERSION}"' in runtime
    assert "org.opencontainers.image.revision=$VCS_REF" in runtime
    assert runtime.index("COPY --chown=10001:10001 app ./app") < runtime.index("python -m app.build_info")
    assert runtime.index('ARG VCS_REF=""') > runtime.index("COPY --from=browser --chown=0:0 /ms-playwright /ms-playwright")
    assert runtime.index("python -m app.build_info") < runtime.index("USER 10001:10001")
    assert 'build_diagnostics' in runtime
    assert f"PRODUCTION_IMAGE=mohankrishna999/portal-validator:{VALIDATOR_VERSION}" in (REPO / "Dockerfile-debug").read_text()
    assert f"FRONTEND_VERSION = '{VALIDATOR_VERSION}'" in (REPO / "app/static/app.js").read_text()


def test_frontend_footer_runtime_and_browser_release_match():
    from app.version import VALIDATOR_VERSION

    assert f"Portal Validator {VALIDATOR_VERSION}</span>" in (REPO / "app/static/index.html").read_text()
    dockerfile = (REPO / "Dockerfile").read_text()
    smoke = (REPO / "tests/release_image_smoke.py").read_text()
    version = "159.0.8154.112"
    for package in ("chrome", "chrome-headless-shell"):
        assert f"/{version}/linux64/{package}-linux64.zip" in dockerfile
    assert f"b.version == '{version}'" in dockerfile
    assert f'assert browser.version == "{version}"' in smoke
