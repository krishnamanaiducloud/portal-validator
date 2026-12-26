#!/usr/bin/env bash
# Local-only lab. All clients run inside the validator's network namespace.
set -euo pipefail
cd "$(dirname "$0")"
network=pv-bounded-load
server=pv-load-validator
sites=pv-load-sites
base=/var/tmp/pv-release-20261225/load
scope=pv-readiness-load
case "${1:-}" in
  up)
    image=$(docker image inspect --format '{{.Id}}' "${2:?Supply a locally available validator image}")
    [[ $(awk '/MemAvailable:/{print $2}' /proc/meminfo) -ge 3145728 ]] || { echo 'Less than 3 GiB available'; exit 1; }
    [[ ! -e "$base" && "$(realpath -m "$base")" == "$base" ]] || { echo "Check existing lab at $base"; exit 1; }
    mkdir -p "$base/lab" "$base/public"
    install -m 0700 -o 10001 -g 10001 -d "$base/evidence"
    cp -L /etc/ssl/certs/ISRG_Root_X1.pem "$base/public/ISRG_Root_X1.crt"
    cp site.py exercise.py serve_lab.py load.py assess.py campaign.py "$base/lab/"
    chmod 755 "$base/lab" "$base/public"
    chmod 644 "$base"/{lab/*.py,public/*.crt}
    touch "$base/.pv-load"
    printf '%s\n' "$image" > "$base/evidence/image.txt"
    (cd "$base/lab"; sha256sum *.py) > "$base/evidence/lab.sha256"
    docker network create --label "$scope=yes" --internal "$network" >/dev/null
    aliases=()
    for i in $(seq -w 0 499); do aliases+=(--network-alias "site-$i.synthetic.test"); done
    opts=(--pull=never --read-only --network "$network" --label "$scope=yes" --user 10001:10001
          --cap-drop ALL --security-opt no-new-privileges --log-driver local --log-opt max-size=2m
          --log-opt max-file=2 -v "$base/lab:/lab:ro")
    docker run -d "${opts[@]}" --name "$sites" --memory 256m --memory-swap 256m --cpus 1 \
      --pids-limit 128 --no-healthcheck "${aliases[@]}" --entrypoint python "$image" /lab/site.py
    docker run -d "${opts[@]}" --name "$server" --memory 2g --memory-swap 2g --cpus 3 \
      --pids-limit 900 --tmpfs /tmp:rw,nosuid,nodev,size=384m --shm-size=384m \
      -v "$base/evidence:/evidence" -v "$base/public:/etc/portal-validator/zscaler:ro" \
      -v /etc/ssl/certs/ca-certificates.crt:/etc/portal-validator/certs/ca-bundle.crt:ro \
      -e MAX_CONCURRENT_SCANS=4 -e MAX_SCAN_JOBS=100 "$image" python /lab/serve_lab.py
    for _ in {1..40}; do
      if docker exec "$server" python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8080/healthz', timeout=2)" 2>/dev/null; then exit 0; fi
      sleep 1
    done
    exit 1 ;;
  smoke|verify|campaign)
    test "$(docker inspect -f '{{index .Config.Labels "pv-readiness-load"}}' "$server")" = yes
    if [[ "$1" == campaign ]]; then
      docker exec -d "$server" python -u /lab/campaign.py
    else
      docker exec -d "$server" python -u /lab/load.py "$1"
    fi
    echo "Track $base/evidence/$1/state.json" ;;
  status)
    cat "$base"/evidence/*/state.json
    if [[ -f "$base/evidence/campaign/assessment.json" ]]; then
      cat "$base/evidence/campaign/assessment.json"
    fi ;;
  down)
    [[ -f "$base/.pv-load" && "$(realpath "$base")" == "$base" ]]
    for name in "$server" "$sites"; do
      if [[ $(docker container inspect -f '{{index .Config.Labels "pv-readiness-load"}}' "$name" 2>/dev/null || true) == yes ]]; then
        docker rm -f "$name"
      fi
    done
    if [[ $(docker network inspect -f '{{index .Labels "pv-readiness-load"}}' "$network" 2>/dev/null || true) == yes ]]; then
      docker network rm "$network"
    fi
    mv -T --no-clobber "$base" "$base-$(date -u +%Y%m%dT%H%M%SZ)" ;;
  *) echo 'Usage: bash tests/readiness_lab/load.sh up IMAGE|smoke|verify|campaign|status|down' >&2; exit 2 ;;
esac
