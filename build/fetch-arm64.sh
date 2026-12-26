#!/usr/bin/env bash
# Resolve ARM64 packages from a signed Wolfi index. The target also verifies
# the repository and every installed APK using the pinned image's own keys.
set -euo pipefail
umask 077
repository=${1:?provide a new directory for the offline Wolfi packages}
mkdir -m 700 -- "$repository"
repository=$(realpath "$repository")
mkdir "$repository/aarch64"
mirror=https://apk.cgr.dev/chainguard/aarch64
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 --max-time 45 "$mirror/APKINDEX.tar.gz" -o "$repository/aarch64/APKINDEX.tar.gz"
base=$(awk '$1=="FROM" && $4=="runtime-base" {print $2}' Dockerfile)
[[ "$base" =~ ^cgr\.dev/chainguard/wolfi-base:[^@]+@sha256:[a-f0-9]{64}$ ]]
urls=$(mktemp)
trap 'rm -f -- "$urls"' EXIT
docker run --rm --network none --cap-drop ALL --read-only --tmpfs /tmp -w /tmp \
  -v "$repository:/repo:ro" --entrypoint /usr/bin/apk "$base" \
  --repositories-file /dev/null --no-network --arch aarch64 --repository /repo --no-cache \
  fetch --recursive --simulate --url bash git build-base autoconf automake libtool linux-headers \
  openssl-dev zlib-dev pkgconf glibc-2.44 tini python-3.15 libnss-tools openssl font-opensans \
  libatk-bridge-2.0 libxcomposite libxdamage libxfixes libxrandr libxkbcommon mesa-gbm pango \
  libx11 libxcb libxext libstdc++ libatomic libexpat1 dbus-libs libudev > "$urls"
test -s "$urls"
if grep -qvE '^/repo/aarch64/[a-zA-Z0-9_+.-]+\.apk$' "$urls"; then
  echo 'Invalid package selection' >&2
  exit 1
fi
cd "$repository/aarch64"
cut -d/ -f4 "$urls" | xargs -r -P4 -n1 sh -c '
  curl --fail --silent --show-error --location --proto "=https" --proto-redir "=https" \
    --retry 4 --max-time 45 "$1/$2" -o "$2"
' fetch "$mirror"
