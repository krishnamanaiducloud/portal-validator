#!/usr/bin/env bash
# No public listeners. All 120 names are on a dedicated internal Docker network.
set -euo pipefail
cd "$(dirname "$0")"
name=pv-readiness-sites
dir=/tmp/pv-ready/scenario
case "$1" in
  up)
    mkdir -p "$dir"
    printf 'up\n' >"$dir/state"
    chmod 755 "$dir"
    chmod 644 "$dir/state"
    docker network create --internal --label pv-readiness=sites "$name" >/dev/null
    aliases=()
    for i in $(seq -w 0 119); do aliases+=(--network-alias "site-$i.synthetic.test"); done
    docker run -d --pull=never --label pv-readiness=sites --name "$name" --network "$name" \
      --cap-drop ALL --security-opt no-new-privileges --read-only --pids-limit 160 --no-healthcheck \
      --memory 256m --cpus 1 --user 10001:10001 \
      -v "$dir":/scenario:ro -v "$PWD/site.py":/site.py:ro \
      "${aliases[@]}" --entrypoint python "$2" /site.py
    ;;
  down)
    test "$(docker inspect -f '{{index .Config.Labels "pv-readiness"}}' "$name")" = sites
    docker rm -f "$name"
    test "$(docker network inspect -f '{{index .Labels "pv-readiness"}}' "$name")" = sites
    docker network rm "$name"
    ;;
  *) exit 2 ;;
esac
