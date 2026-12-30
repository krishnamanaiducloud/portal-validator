# Build SQLite 3.55.0 with 13 pinned upstream backports, keeping the upstream ABI.
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc AS sqlite-build
RUN apk add --no-cache build-base sqlite-libs=3.55.0-r0 readline-dev patch binutils python3 tcl-dev unzip gawk
WORKDIR /build
ADD --checksum=sha256:1d9c4569215c99f8e8e1c4a8aa405a89105de45bb1ce010a6bfba9dfa74049e8 https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz sqlite.tgz
ADD --checksum=sha256:4830e2ce627094be922e9f6ecb76eebd2bfa0cd7b380bb9082512959c3e95cce https://github.com/sqlite/sqlite/commit/3504ed01978e059f6cdc1610d91e6ce77b59cd2b.patch 152923.patch
ADD --checksum=sha256:e3b32a94be1f904b073bf45bd0dbac19dab23658bd010dc464d67e19dced9efb https://github.com/sqlite/sqlite/commit/028c36f0c9d947aae67fe00aa37b7464c6596d7a.patch 154741.patch
ADD --checksum=sha256:104d79ae121b5c9736413ecf684a8fbcd7ac81f7969617983434aeb9f69cc1c0 https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e.patch 154740.patch
ADD --checksum=sha256:0a0e696633ed80f934a94b218636d4f70d02eb590c64a2601f0621007e4aa126 https://github.com/sqlite/sqlite/commit/2f98790dd224128726c92a5771334d50fbab5f3a.patch 154739.patch
ADD --checksum=sha256:6943d501ffd58b7ba814f1eb0fc9d2ed1bfe6c6ff6e138620499473d6246441c https://github.com/sqlite/sqlite/commit/ef6e3bae4ef5aa837eb6a0eee60c2a570c1bfe78.patch follow-recursive-fts5-content-table.patch
ADD --checksum=sha256:67590ed435cbaa0acc49bc6c4543d0e26af18e646a6e7b1eaa53417e8e270dd7 https://github.com/sqlite/sqlite/commit/f9cbbafe7690782bd10369169e0576fbdc771180.patch follow-fts5-content-rowid-check.patch
ADD --checksum=sha256:2a4dbe9a39435fb23400dbd83fb1e37953dfe7287452bbde452c293968fcfddb https://github.com/sqlite/sqlite/commit/64d79a5962b8ab0dbc77526a41efdc3002c740b6.patch follow-result-value-no-pointer.patch
ADD --checksum=sha256:8c8d21165c63f22890c2c5e54907fd8d9f1fffbea5da35777948ca2069b5b639 https://github.com/sqlite/sqlite/commit/ba0c2b9d4a8f3a74f72b5b6ba05bfc3b711740ed.patch follow-fts5-aux-cursor-eof-recheck.patch
ADD --checksum=sha256:48ae7003a9165176f90a968be0ac385c9d143d5117a3415f5871e4b757eec44a https://github.com/sqlite/sqlite/commit/16f67c7617d001c700c2d21720dd835aeca9239c.patch token-eof.patch
ADD --checksum=sha256:71c0fb95364b6d4105da06a99e634e9077233d4828e9fe224ce7fa5a3453b1e5 https://github.com/sqlite/sqlite/commit/a15b130777d681d6c5c4667282cc16cc1190ae36.patch index-colset.patch
ADD --checksum=sha256:5d829aa64862b16cd30631b2ecae5243515742ee7491af423df654412dc89dc3 https://github.com/sqlite/sqlite/commit/152da2a6123ffc311ffdf24a843fe0f3360a43c0.patch merge-64.patch
ADD --checksum=sha256:2b8a416fb8b7161e41a938ca06d777fa08f6764fcfc0a9cc56fb8b762ae3ee68 https://github.com/sqlite/sqlite/commit/9191c5ff8636ffec6551f95038c2975f102153c0.patch index-overread.patch
ADD --checksum=sha256:9c812337be3f1064434fa410d861e87d78ce400a34472aebd883b3a41eaa1a8f https://github.com/sqlite/sqlite/commit/e11b6757431909b93c13ba7b7787669251cf0a35.patch vocab-uaf.patch
COPY build/sqlite/apply-sqlite.py build/sqlite/compile.sh build/sqlite/verify.sh build/sqlite/metadata.py ./
RUN --network=none sh compile.sh && sh verify.sh && python3 -IB metadata.py

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS sqlite-package
RUN apk add --no-cache abuild openssl tar
COPY --from=sqlite-build /pkg /pkg
COPY build/sqlite/package.sh /package.sh
RUN --network=none --mount=type=tmpfs,target=/sign sh -o pipefail /package.sh


FROM cgr.dev/chainguard/wolfi-base:latest@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc AS runtime-base

# Build the ALSA library with the upstream security fixes that have not yet
# reached the Wolfi package repository. Keep the fixes pinned to immutable
# commits and run upstream's own test suite in this stage.
FROM cgr.dev/chainguard/python:latest-dev@sha256:debc96cee31cdff9b5b26fb8cc95c5bf7ebcd3ed13ec8f4f04d010ade64ef4e6 AS alsa-builder
USER 0
RUN apk add --no-cache bash git build-base autoconf automake libtool linux-headers
RUN git clone https://github.com/alsa-project/alsa-lib.git /src/alsa-lib \
 && git -C /src/alsa-lib checkout --detach a7babcb8e6361719bf18fa96f11354d125447500 \
 && git -C /src/alsa-lib config user.name "Security Build" \
 && git -C /src/alsa-lib config user.email security-build@example.invalid \
 && git -C /src/alsa-lib fetch origin \
      refs/pull/526/head:refs/remotes/origin/pr526 \
      refs/pull/524/head:refs/remotes/origin/pr524 \
 && git -C /src/alsa-lib cherry-pick \
      f84cd4ced7b36fddb8e4ee24404cf7c091d27020 \
      c169d5924eeac1baf149f3d8a5fe282e2f07e0be \
      585c0e1861b8435d40124ea461c21a1251e4dbac \
      aa0a70b142127bd61b182923e2d8d6e3f5ba7950 \
 && cd /src/alsa-lib \
 && ./gitcompile --disable-aload --prefix=/usr --libdir=/usr/lib \
      --with-plugindir=/usr/lib/alsa-lib --with-pkgconfdir=/usr/lib/pkgconfig --disable-static \
 && make check \
 && make DESTDIR=/install install

# The venv is copied into a runtime that installs python-3.15, so the builder
# must stay on a Python 3.15 digest; the assertion below catches minor drift.
FROM cgr.dev/chainguard/python:latest-dev@sha256:debc96cee31cdff9b5b26fb8cc95c5bf7ebcd3ed13ec8f4f04d010ade64ef4e6 AS builder

ARG BROWSER_PLAYWRIGHT_VERSION=1.65.1
ARG BROWSER_REVISION=1255
ARG PYTHON_DRIVER_REVISION=1254
ARG TARGETARCH

ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    npm_config_fetch_timeout=30000 npm_config_fetch_retries=5 \
    npm_config_fetch_retry_mintimeout=1000 npm_config_fetch_retry_maxtimeout=10000

USER 0
WORKDIR /app
COPY requirements.txt .
RUN --mount=type=cache,id=portal-validator-builder-apks-${TARGETARCH},target=/var/cache/apk,sharing=locked \
    set -eu; \
    python -c "import sys; assert sys.version_info[:2] == (3, 15), sys.version"; \
    installed=0; \
    for attempt in 1 2 3 4 5; do \
      if timeout 120 apk --cache-dir /var/cache/apk --cache-max-age 0 \
        --timeout 60 --no-progress add nodejs-24 npm; then \
        installed=1; break; \
      fi; \
      echo "Builder package installation failed; retry $attempt" >&2; \
      sleep "$attempt"; \
    done; \
    test "$installed" = 1; \
    python -m venv /app/.venv \
    && /app/.venv/bin/pip install --no-cache-dir --no-compile -r requirements.txt \
    && npx --yes "playwright@${BROWSER_PLAYWRIGHT_VERSION}" install chromium \
    && test -d "/ms-playwright/chromium-${BROWSER_REVISION}" \
    && test -d "/ms-playwright/chromium_headless_shell-${BROWSER_REVISION}" \
    && ln -s "chromium-${BROWSER_REVISION}" "/ms-playwright/chromium-${PYTHON_DRIVER_REVISION}" \
    && ln -s "chromium_headless_shell-${BROWSER_REVISION}" "/ms-playwright/chromium_headless_shell-${PYTHON_DRIVER_REVISION}" \
    && chgrp -R 0 /ms-playwright \
    && chmod -R a+rX,go-w /ms-playwright \
    && /app/.venv/bin/python -c "from pathlib import Path; from playwright.sync_api import sync_playwright; manager = sync_playwright().start(); browser_path = Path(manager.chromium.executable_path); print(f'Playwright expected Chromium: {browser_path}'); assert browser_path.is_file(), f'Playwright Chromium missing: {browser_path}'; assert str(browser_path).startswith('/ms-playwright/'), f'Unexpected Chromium location: {browser_path}'; manager.stop(); print('Playwright Chromium installation verified')" \
    && /app/.venv/bin/pip uninstall -y pip setuptools

# Install only signed runtime packages; Node, npm and browser download tooling
# remain confined to the separate builder stage above.
# Keep both Playwright launch modes on the same stable browser patch.
FROM node:26.15.1-bookworm-slim@sha256:7aca44a7e957ff8170d0ea1fcfdc4c5828cd31927abd829007d4e5b668ad207e AS driver-node
FROM builder AS driver
# The Python wheel embeds a separate Node runtime for the Playwright driver.
COPY --from=driver-node /usr/local/bin/node /app/.venv/lib/python3.15/site-packages/playwright/driver/node
RUN test "$(/app/.venv/lib/python3.15/site-packages/playwright/driver/node --version)" = v26.15.1

FROM builder AS browser
ADD --checksum=sha256:6b10f4a9d82f26bff4c2ad4884f3ff955245de7cd8c9ec0745eee485fdd2f4eb https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/linux64/chrome-linux64.zip /tmp/chrome.zip
ADD --checksum=sha256:698e182d4e1144476a76e1453057a7cd8b4a5532270ff8813942df620b02a802 https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/linux64/chrome-headless-shell-linux64.zip /tmp/shell.zip
RUN test "$TARGETARCH" = amd64 && python - <<'PY'
from pathlib import Path
from zipfile import ZipFile
import os, shutil
for archive, kind, folder in [('chrome','chromium','chrome-linux64'), ('shell','chromium_headless_shell','chrome-headless-shell-linux64')]:
    parent = Path('/ms-playwright') / (kind + '-' + os.environ['BROWSER_REVISION'])
    shutil.rmtree(parent / folder)
    with ZipFile('/tmp/' + archive + '.zip') as bundle:
        for entry in bundle.infolist():
            assert entry.filename.startswith(folder + '/')
            dest = Path(bundle.extract(entry, parent))
            dest.chmod(0o755 if entry.is_dir() or (entry.external_attr >> 16) & 0o111 else 0o644)
PY

# Chromium needs the CUPS client library. Local printer discovery is unnecessary.
FROM alsa-builder AS cups-builder
ADD --checksum=sha256:7ec48cf2a818266a31f8c38cb4c986c689f7776605de83b352a55e7281bea70f https://github.com/OpenPrinting/cups/releases/download/v2.4.21/cups-2.4.21-source.tar.gz /tmp/cups.tar.gz
RUN apk add --no-cache openssl-dev zlib-dev pkgconf \
    && tar -xzf /tmp/cups.tar.gz -C /tmp && cd /tmp/cups-2.4.21 \
    && ./configure --prefix=/usr --with-tls=openssl --disable-static \
    && make -C cups -j2 libcups.so.2 \
    && ! readelf -d cups/libcups.so.2 | grep -i avahi

FROM runtime-base AS runtime-packages
ARG APK_REPOSITORY=https://apk.cgr.dev/chainguard
ARG TARGETARCH
USER 0
# The current Python builder carries the newest Wolfi trust store. Copy it
# before apk resolves runtime packages so newly rotated repository chains are
# verified without disabling TLS or signature checks.
COPY --from=builder --chown=0:0 --chmod=0644 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN --mount=type=cache,id=portal-validator-runtime-apks-${TARGETARCH},target=/var/cache/apk,sharing=locked \
    set -eu; \
    printf '%s\n' "$APK_REPOSITORY" > /tmp/runtime-repositories; \
    installed=0; \
    for attempt in 1 2 3 4 5; do \
      if timeout 120 apk --repositories-file /tmp/runtime-repositories \
        --cache-dir /var/cache/apk --cache-max-age 0 --timeout 60 --no-progress add \
        'glibc-2.44>=2.44-r38' tini python-3.15 libnss-tools openssl font-opensans libatk-bridge-2.0 \
        libxcomposite libxdamage libxfixes libxrandr libxkbcommon \
        mesa-gbm pango libx11 libxcb libxext libstdc++ libatomic libexpat1 dbus-libs libudev; then \
        installed=1; break; \
      fi; \
      echo "Runtime package installation failed; retry $attempt" >&2; \
      sleep "$attempt"; \
    done; \
    test "$installed" = 1; \
    rm -f /tmp/runtime-repositories

# Use the build-only APK key, never enroll it in the published image.
RUN --network=none --mount=type=bind,from=sqlite-package,source=/out,target=/input \
    echo 'b94b80eafe6d38098858611821d2a52b839b0efbf94f41211feafd781339d6ef  /usr/lib/libsqlite3.so.3.55.0' | sha256sum -c - \
    && apk --no-network --keys-dir /input/keys add /input/sqlite-libs-3.55.0_p2-r0.apk \
    && echo '3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b  /usr/lib/libsqlite3.so.0' | sha256sum -c -

# Start with a clean filesystem so no vulnerable package layer is shipped.
FROM scratch AS runtime-packages-fixed
COPY --from=runtime-packages / /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
FROM runtime-packages-fixed

ARG APK_REPOSITORY=https://apk.cgr.dev/chainguard

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    MAX_CONCURRENT_SCANS=2 SESSION_STATE_DIR=/auth PATH=/app/.venv/bin:$PATH

USER 0
WORKDIR /app
# Verify the upstream CA-based hostname fix without modifying the standard library.
RUN /usr/bin/python3.15 -B - <<'PY'
import ssl
from unittest.mock import patch
original = ssl._create_stdlib_context
for bundle in (None, '/etc/ssl/certs/ca-certificates.crt'):
    contexts = []
    def capture(*args, **kwargs):
        context = original(*args, **kwargs)
        contexts.append(context)
        return context
    with patch.object(ssl, '_create_stdlib_context', capture), \
         patch.object(ssl, 'create_connection', side_effect=ConnectionRefusedError):
        try:
            ssl.get_server_certificate(('localhost', 443), ca_certs=bundle)
        except ConnectionRefusedError:
            pass
    assert contexts[0].check_hostname == (bundle is not None)
    assert contexts[0].verify_mode == (ssl.CERT_REQUIRED if bundle else ssl.CERT_NONE)
PY
RUN set -eux; \
    glibc_version="$(awk '/^P:/ { package=substr($0,3) } /^V:/ && package ~ /^glibc(-[0-9.]+)?$/ { print substr($0,3); exit }' /usr/lib/apk/db/installed)"; \
    test -n "$glibc_version"; \
    test "$(apk version -t "$glibc_version" 2.44-r38)" != '<'; \
    printf '%s\n' "$APK_REPOSITORY" > /etc/apk/repositories; \
    addgroup -g 10001 validator; \
    adduser -D -H -u 10001 -G validator -s /sbin/nologin validator; \
    mkdir -p /auth /app; \
    chown -R 10001:10001 /auth /app

ENV HOME=/tmp/portal-validator-home \
    PORTAL_VALIDATOR_MANAGED_CA_BUNDLE=/etc/portal-validator/certs/ca-bundle.crt \
    CHROMIUM_NSS_DB=/tmp/portal-validator-home/.local/share/pki/nssdb \
    RUNTIME_CA_BUNDLE=/tmp/portal-validator-home/.portal-validator/ca-bundle.crt \
    SSL_CERT_FILE=/tmp/portal-validator-home/.portal-validator/ca-bundle.crt \
    REQUESTS_CA_BUNDLE=/tmp/portal-validator-home/.portal-validator/ca-bundle.crt \
    CURL_CA_BUNDLE=/tmp/portal-validator-home/.portal-validator/ca-bundle.crt

COPY --from=driver --chown=10001:10001 /app/.venv /app/.venv
COPY --from=browser --chown=0:0 /ms-playwright /ms-playwright
COPY --from=alsa-builder /install/usr/lib/libasound.so.2.0.0 /usr/lib/libasound.so.2.0.0
COPY --from=cups-builder /tmp/cups-2.4.21/cups/libcups.so.2 /usr/lib/libcups.so.2
COPY --from=cups-builder /tmp/cups-2.4.21/LICENSE /usr/share/licenses/cups/LICENSE
COPY --chown=10001:10001 --chmod=0555 container-entrypoint.sh /app/container-entrypoint.sh
COPY --chown=10001:10001 app ./app

# Source identity must not invalidate unchanged OS/venv/browser layers.
ARG VCS_REF=""
ARG BUILD_TIMESTAMP=""
LABEL org.opencontainers.image.version="1.13.15.6-patched" \
    org.opencontainers.image.revision=$VCS_REF \
    org.opencontainers.image.created=$BUILD_TIMESTAMP

RUN python -m app.build_info --git-commit "$VCS_REF" --timestamp "$BUILD_TIMESTAMP" \
    && ln -sf libasound.so.2.0.0 /usr/lib/libasound.so.2 \
    && python -c "from app.build_info import build_diagnostics; identity = build_diagnostics(); assert identity['source_integrity']['status'] != 'MISMATCH', identity; print('Final runtime build identity verified')" \
    && python -c "from pathlib import Path; from playwright.sync_api import sync_playwright; manager = sync_playwright().start(); browser_path = Path(manager.chromium.executable_path); print(f'Playwright expected Chromium: {browser_path}'); assert browser_path.is_file(), f'Playwright Chromium missing: {browser_path}'; manager.stop(); print('Final runtime Playwright Chromium verified')" \
    && command -v certutil >/dev/null \
    && command -v tini >/dev/null \
    && HOME=/tmp/portal-validator-build-home python -c "from playwright.sync_api import sync_playwright; p = sync_playwright().start(); b = p.chromium.launch(headless=True); print(f'Final runtime Chromium version: {b.version}'); assert b.version == '159.0.8154.112', b.version; page = b.new_page(); page.set_content('<title>Portal Validator browser check</title>'); assert page.title() == 'Portal Validator browser check'; b.close(); p.stop(); print('Final runtime Chromium launch and page render verified')" \
    && rm -rf /tmp/portal-validator-build-home

USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"]
ENTRYPOINT ["/app/container-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers"]
