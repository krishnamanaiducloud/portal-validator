"""Stage a Linux ARM64 release context from the reviewed production recipe.

The native recipe ships two linux64 archives and two x86_64 SQLite hashes.
Keep those checks intact. Require matching ARM64 inputs at the same versions,
including the full backport/ABI checks and the signed downstream APK.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil


ROOT = Path(__file__).resolve().parents[1]
SQLITE_BASE = "5228db947ba86b50a21be753f7ebc619585d5d4f873311b62d14215dbe5aff46"
SQLITE_FIXED = "9786e147cd3e48d81c568d1b8e3b532e793334b02883980adb0bbcb21bd7c2af"
AMD_BASE = "b94b80eafe6d38098858611821d2a52b839b0efbf94f41211feafd781339d6ef"
AMD_FIXED = "3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b"
LOCAL_INSTALL = ("RUN --network=none --mount=type=bind,source=apks,target=/repo "
                 "apk --repositories-file /dev/null --repository /repo --no-network add --no-cache ")
BROWSER = r"""FROM builder AS browser
ADD --checksum=sha256:e843c235a8544e90d5db31d8113d49b3cffc40e57e3701280791a455c2994b5d https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/linux-arm64/chrome-linux-arm64.zip /tmp/chrome.zip
ADD --checksum=sha256:c9133d3f2ab193c266b6b5611e65d30813c8168896e15d00440df4030757bd00 https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/linux-arm64/chrome-headless-shell-linux-arm64.zip /tmp/shell.zip
RUN test "$TARGETARCH" = arm64 && python - <<'PY'
from pathlib import Path
from zipfile import ZipFile
import os
for archive, kind, folder in [('chrome','chromium','chrome-linux-arm64'), ('shell','chromium_headless_shell','chrome-headless-shell-linux-arm64')]:
    parent = Path('/ms-playwright') / (kind + '-' + os.environ['PYTHON_DRIVER_REVISION'])
    with ZipFile('/tmp/' + archive + '.zip') as bundle:
        for entry in bundle.infolist():
            assert entry.filename.startswith(folder + '/') and '..' not in Path(entry.filename).parts
            dest = Path(bundle.extract(entry, parent))
            dest.chmod(0o755 if entry.is_dir() or (entry.external_attr >> 16) & 0o111 else 0o644)
    binary = parent / folder / ('chrome' if archive == 'chrome' else 'chrome-headless-shell')
    with binary.open('rb') as src:
        header = src.read(20)
    assert header[:4] == b'\x7fELF' and int.from_bytes(header[18:20], 'little') == 183, binary
    print('Verified ARM64 browser binary', binary)
PY
"""


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Review the changed production recipe before building ARM64")
    return text.replace(old, new)


def render() -> str:
    base = (ROOT / "Dockerfile").read_text()
    base = once(base, AMD_BASE, SQLITE_BASE)
    base = once(base, AMD_FIXED, SQLITE_FIXED)
    base = once(base, "RUN apk add --no-cache build-base", "RUN apk add --timeout 35 --no-cache build-base")
    base = once(base, " && python3 -IB metadata.py", "\nCOPY build/sqlite/metadata-arm.py ./\nRUN --network=none python3 -IB metadata-arm.py")
    for package in ("bash git", "openssl-dev zlib-dev"):
        base = once(base, "RUN apk add --no-cache " + package, LOCAL_INSTALL + package)
    start = base.index("    && npx --yes ")
    stop = base.index("    && /app/.venv/bin/pip uninstall", start)
    base = base[:start] + base[stop:]
    start = base.index("FROM builder AS browser")
    stop = base.index("FROM alsa-builder AS cups-builder", start)
    base = base[:start] + BROWSER + base[stop:]
    # Resolve the authenticated APK repository once on the build host. The
    # emulated target uses its own pinned trust store to verify every package.
    start = base.index("RUN --mount=type=cache,id=portal-validator-runtime-apks-")
    packages = base.index("        'glibc-2.44>=", start)
    end = base.index("; then", packages)
    base = (base[:start] + LOCAL_INSTALL + "\\\n" + base[packages:end]
            + "\n" + base[base.index("# Use the build-only APK key", end):])
    # BuildKit's userspace emulator can run the Python runtime but may be
    # unable to spawn Chromium GPU processes. Keep the exact candidate for
    # offline inventory and native testing. The default target must still
    # complete the browser launch AND page-render test as the service user.
    base = once(base, "FROM runtime-packages-fixed\n", "FROM runtime-packages-fixed AS arm64-candidate\n")
    start = base.index("    && HOME=/tmp/portal-validator-build-home python")
    stop = base.index("\nUSER 10001:10001", start)
    smoke = base[start:stop].removeprefix("    && ")
    base = base[:start].rstrip().removesuffix("\\").rstrip() + "\n" + base[stop:]
    return base + "\nFROM arm64-candidate AS arm64-verified\nRUN " + smoke


def prepare(output: Path, packages: Path) -> None:
    if not (packages / "aarch64" / "APKINDEX.tar.gz").is_file():
        raise ValueError("Provide a local signed aarch64 APK repository")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    shutil.copytree(packages, output / "apks")
    shutil.copytree(ROOT / "app", output / "app", ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"))
    for name in ("requirements.txt", "requirements-dev.txt", "container-entrypoint.sh", "Dockerfile-debug"):
        shutil.copy2(ROOT / name, output / name)
    sqlite = output / "build" / "sqlite"
    sqlite.mkdir(parents=True)
    for name in ("compile.sh", "package.sh", "apply-sqlite.py", "verify.sh", "metadata.py"):
        src = (ROOT / "build" / "sqlite" / name).read_text()
        if name == "compile.sh":
            src = once(src, AMD_BASE, SQLITE_BASE)
        if name == "package.sh":
            src = once(src, 'test "$arch" = x86_64', 'test "$arch" = aarch64')
        if name == "metadata.py":
            (sqlite / "metadata-arm.py").write_text(once(src, AMD_FIXED, SQLITE_FIXED))
        (sqlite / name).write_text(src)
        (sqlite / name).chmod(0o700)
    (output / "Dockerfile").write_text(render())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--packages", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.output, args.packages)
