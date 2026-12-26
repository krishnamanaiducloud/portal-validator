# Protected portal lab

Run from the repository root in Linux or WSL with local Docker, Bash, OpenSSL, curl and permission to change file ownership to UID 101. Use a Python environment with the project's Playwright version and Chromium installed. The fixture runs a real ModSecurity gateway with OWASP CRS in front of a dynamic test portal. It does not simulate a Cloudflare challenge.

## Prepare the fixture

Use a dedicated Docker host or trusted local workstation. The two fixture networks are internal and neither fixture publishes a port. The validator also uses the default bridge for a loopback-only dashboard. The validator API has no login. Keep the generated environment file, rule and private key local. Docker administrators can read container environment variables.

```bash
docker pull owasp/modsecurity-crs@sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab
docker pull nginx@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236
docker build -t portal-validator:health-prod .
bash tests/waf_lab/lab.sh up
bash tests/waf_lab/lab.sh check
```

`up` creates a one-day server certificate, a disposable CA and a random monitoring token. It runs the same controls as `check`. Expect verified TLS, HTTP 403 for anonymous requests and an incorrect token, and HTTP 200 with the approved header on three pages, `/api/summary` and `/health`.

## Run the checks

Use the same Bash session throughout. The host needs a free loopback port and the system CA bundle at the path below.

```bash
lab=/tmp/pv-health/waf
validator=$(docker run -d --pull=never --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=500m \
  --shm-size=512m -p 127.0.0.1::8080 --env-file "$lab/validator.env" \
  -v "$lab/profiles.json:/profiles.json:ro" \
  -v "$lab/ca:/etc/portal-validator/zscaler:ro" \
  -v /etc/ssl/certs/ca-certificates.crt:/etc/portal-validator/certs/ca-bundle.crt:ro \
  portal-validator:health-prod)
docker network connect pv-health-waf "$validator"
export PORTAL_VALIDATOR_URL="http://$(docker port "$validator" 8080/tcp)"
curl -fsS --retry 20 --retry-connrefused --retry-delay 1 "$PORTAL_VALIDATOR_URL/healthz"
export BROWSER_ENGINE=chromium
python tests/waf_lab/verify.py
python tests/waf_lab/dashboard.py
```

The API test expects zero of three known pages validated anonymously and all three validated with the `lab` profile. The independent HTTP probe remains anonymous in both scans. The dashboard test checks both outcomes, JSON downloads and desktop and mobile widths. Repeat both scripts with `BROWSER_ENGINE=firefox` or `webkit` only on a validator image with that engine installed. The dashboard driver itself uses Chromium.

## Tear down

Run cleanup even after a failed check. Save the sanitized `$lab/checks.log` separately first if needed. Remove any other validator containers attached to the fixture before removing its networks. The final command deletes the generated credentials, certificates and check log.

```bash
docker rm -f "$validator"
bash tests/waf_lab/lab.sh down
```
