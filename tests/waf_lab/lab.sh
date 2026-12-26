#!/usr/bin/env bash
# Local Linux Docker fixture. Nothing is published on a host port.
set -euo pipefail
set +x
umask 077
cd "$(dirname "$0")"
base=/tmp/pv-health/waf
gateway=owasp/modsecurity-crs@sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab
backend=nginx@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236

check() {
    # Pass the generated value to curl on stdin, never in argv, output or logs.
    local path="$1" mode="$2" expected="$3" result
    result=$(
        case "$mode" in
            authorized) sed -n 's/^PV_LAB_MONITOR_TOKEN=\(.*\)$/header = "X-Monitor-Token: \1"/p' "$base/validator.env" ;;
            incorrect) printf 'header = "X-Monitor-Token: incorrect"\n' ;;
            anonymous) : ;;
        esac | docker exec -i pv-health-gateway curl -sS --config - --max-time 5 \
            --cacert /lab-ca.crt --resolve portal.test:8443:127.0.0.1 \
            --write-out '%{http_code}' --output /dev/null "https://portal.test:8443$path"
    )
    printf '%s %s %s\n' "$mode" "$path" "$result"
    [[ "$result" == "$expected" ]]
}

case "${1:-}" in
    down)
        [[ -f "$base/.pv-waf-lab" && ! -L "$base" && "$(realpath "$base")" == "$base" ]] || exit 1
        for name in pv-health-gateway pv-health-origin; do
            if [[ "$(docker inspect --format '{{index .Config.Labels "pv-waf-lab"}}' "$name" 2>/dev/null || true)" == yes ]]; then
                docker rm -f "$name" >/dev/null
            fi
        done
        for name in pv-health-waf pv-health-origin; do
            if [[ "$(docker network inspect --format '{{index .Labels "pv-waf-lab"}}' "$name" 2>/dev/null || true)" == yes ]]; then
                docker network rm "$name" >/dev/null
            fi
        done
        rm -f "$base"/{validator.env,profiles.json,server.key,server.crt,ca.key,cert.ext,monitor.conf,server.csr,.pv-waf-lab,checks.log} "$base/ca/lab.crt"
        rmdir "$base/ca" "$base"
        exit ;;
    up)
        mkdir -p /tmp/pv-health
        [[ "$(realpath /tmp/pv-health)" == /tmp/pv-health ]]
        mkdir "$base" "$base/ca"
        touch "$base/.pv-waf-lab"
        openssl req -new -x509 -newkey rsa:2048 -nodes -days 2 -sha256 \
            -subj '/CN=Portal Validator isolated lab CA' -addext 'basicConstraints=critical,CA:TRUE' \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$base/ca.key" -out "$base/ca/lab.crt" 2>/dev/null
        openssl req -new -newkey rsa:2048 -nodes -subj '/CN=portal.test' \
            -keyout "$base/server.key" -out "$base/server.csr" 2>/dev/null
        printf '%s\n' 'subjectAltName=DNS:portal.test' 'extendedKeyUsage=serverAuth' 'basicConstraints=CA:FALSE' > "$base/cert.ext"
        openssl x509 -req -in "$base/server.csr" -CA "$base/ca/lab.crt" -CAkey "$base/ca.key" \
            -set_serial 1 -days 1 -sha256 -extfile "$base/cert.ext" -out "$base/server.crt"
        rm "$base"/{ca.key,server.csr,cert.ext}
        token="$(openssl rand -hex 32)"
        printf 'PV_LAB_MONITOR_TOKEN=%s\nMONITORING_PROFILES_FILE=/profiles.json\n' "$token" > "$base/validator.env"
        cat > "$base/monitor.conf" <<EOF
SecRule &REQUEST_HEADERS:X-Monitor-Token "!@eq 1" "id:10001,phase:1,t:none,deny,status:403,nolog,noauditlog"
SecRule REQUEST_HEADERS:X-Monitor-Token "!@streq $token" "id:10002,phase:1,t:none,deny,status:403,nolog,noauditlog"
EOF
        unset token
        cp profiles.json "$base/"
        chmod 755 "$base/ca"
        chmod 644 "$base/ca/lab.crt" "$base/server.crt" "$base/profiles.json"
        # Only the unprivileged WAF user reads the key and the rule. The parent
        # directory on the host remains mode 0700.
        chown 101:101 "$base/server.key" "$base/monitor.conf"
        docker network create --internal --label pv-waf-lab=yes pv-health-origin >/dev/null
        docker network create --internal --label pv-waf-lab=yes pv-health-waf >/dev/null
        docker run --pull=never --name pv-health-origin --network pv-health-origin --log-driver=none \
            --label pv-waf-lab=yes -d -v "$PWD/default.conf:/etc/nginx/conf.d/default.conf:ro" \
            -v "$PWD/app.html:/usr/share/nginx/html/app.html:ro" "$backend" >/dev/null
        docker run --pull=never --name pv-health-gateway --network pv-health-origin --log-driver=none \
            --label pv-waf-lab=yes -d -e BACKEND=http://pv-health-origin:80 -e SERVER_NAME=portal.test \
            -e SSL_OCSP_STAPLING=off -e MODSEC_AUDIT_ENGINE=Off -e MODSEC_RULE_ENGINE=On \
            -e NGINX_WORKER_PROCESSES=2 -e ACCESSLOG=/dev/null -e ERRORLOG=/dev/null \
            -v "$base/server.key:/etc/nginx/conf/server.key:ro" -v "$base/server.crt:/etc/nginx/conf/server.crt:ro" \
            -v "$base/ca/lab.crt:/lab-ca.crt:ro" \
            -v "$base/monitor.conf:/opt/owasp-crs/rules/REQUEST-900-PV-MONITOR.conf:ro" "$gateway" >/dev/null
        docker network connect --alias portal.test pv-health-waf pv-health-gateway
        for _ in {1..30}; do
            if docker exec pv-health-gateway curl -s --max-time 2 --cacert /lab-ca.crt \
                    --resolve portal.test:8443:127.0.0.1 --output /dev/null https://portal.test:8443/; then break; fi
            sleep 1
        done ;;
    check)
        [[ -f "$base/.pv-waf-lab" && "$(realpath "$base")" == "$base" ]] ;;
    *) echo 'Usage: bash tests/waf_lab/lab.sh up|check|down' >&2; exit 2 ;;
esac

{
    docker exec pv-health-gateway head -n 2 /opt/owasp-crs/rules/REQUEST-901-INITIALIZATION.conf
    docker exec pv-health-gateway grep '^SecRuleEngine On' /etc/modsecurity.d/modsecurity.conf
    front=$(docker run --pull=never --rm --network pv-health-waf -v "$base/ca:/ca:ro" \
        --entrypoint curl "$gateway" -sS --max-time 5 --cacert /ca/lab.crt --output /dev/null \
        --write-out '%{http_code} %{ssl_verify_result}' https://portal.test:8443/)
    [[ "$front" == "403 0" ]]
    printf 'Client network verified DNS, TLS and HTTP 403\n'
    check / incorrect 403
    for path in / /courses /reports /api/summary /health; do
        check "$path" anonymous 403
        check "$path" authorized 200
    done
} | tee "$base/checks.log"
