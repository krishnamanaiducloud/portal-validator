# Dashboard and API access

**A direct application launch defaults to unauthenticated legacy mode.** Use that mode only in an isolated, trusted local environment. Anyone with access can request scans and use configured monitoring identities. The release Helm chart enables secure mode and requires an existing Secret.

Secure mode uses HTTP Basic authentication for the dashboard, static files and every API, including the synchronous scan endpoint. Browsers display their native sign-in prompt. The validator never forwards this credential to a scanned site. Site authentication and scheduled monitoring use separate credentials.

The one public endpoint is `GET /healthz`. It returns `{"status":"ok"}` without a version, network information, monitor names or identity data. A healthy probe confirms that the service is responding. It says nothing about target availability.

## Configure an account

Run the following in a private directory outside the source tree or a build context, with the application installed in the active Python environment. The generator prompts for a password and prints only the credential document. Use a unique random password with 16 to 256 printable characters.

```sh
umask 077
python -m app.dashboard_auth --user auditor --role viewer > users.json
```

For unattended provisioning, add `--password-stdin` and redirect a protected password file to standard input. Keep the password out of command arguments, environment variables, shell history and build logs. The generator writes one JSON object containing a `users` array. For multiple identities, concatenate the array entries from separately generated documents into one `users` array. Never concatenate the documents themselves.

Every entry has exactly `name`, `role` and `password_hash`. Names are case-sensitive, 1 to 64 characters, begin with an ASCII letter or digit and may also contain `_`, `-` and `.`. Choose an opaque account identifier suitable for the audit log. The generator uses PBKDF2-HMAC-SHA256 with 600,000 iterations, a random 16-byte salt and a 32-byte digest. The server accepts at most 256 unique accounts and 64 KiB of UTF-8 JSON. It rejects plaintext credentials, duplicate keys, duplicate identities, unknown fields, unsupported digests, missing files and invalid roles at startup.

Mount `users.json` read-only and grant access only to the service identity. The chart uses the `users.json` key in `dashboard.usersSecret`. Keep dashboard credentials separate from `SESSION_STATE_DIR`, monitoring profiles, scan payloads, source control and chart values. Rotate or remove an account by replacing the mounted Secret and restarting the service. An existing process retains its loaded credentials until it stops.

## Permissions

| Operation | Viewer | Operator | Admin |
| --- | --- | --- | --- |
| Open dashboard and read build details, scan settings and scheduled monitor history | Yes | Yes | Yes |
| Submit public scans, including caller-supplied credentials | No | Yes | Yes |
| Read scan progress, download a report or cancel a job | No | Own jobs | All jobs |
| Discover mounted session profile names or use a mounted session or monitoring identity | No | No | Yes |
| Request private targets, additional authentication hosts or explicit read-only POST approvals | No | No | Yes |

Operators and viewers get an empty list of mounted profiles. Attempts to inspect another operator’s job return the same 404 as an absent job. The server checks ownership before cancellation. The browser may show controls that require more permissions. The API enforces permissions for every request. Site-level SSRF, credential scoping, read-only checks, TLS verification and deployment egress restrictions still apply to administrators.

## Start a loopback-only service

The example assumes a private, absolute path to the mounted file. Use an operator or admin account for scan testing.

```sh
export PORTAL_VALIDATOR_SECURE_MODE=true
export PORTAL_VALIDATOR_USERS_FILE=/etc/portal-validator/auth/users.json
uvicorn app.main:app --host 127.0.0.1 --port 8080 --no-proxy-headers --no-access-log
```

Check that the API challenges an unauthenticated request and accepts a valid credential. The third command prompts for the password.

```sh
curl --fail http://127.0.0.1:8080/healthz
curl -i http://127.0.0.1:8080/api/monitors
curl --fail --user auditor http://127.0.0.1:8080/api/monitors
```

Expect a generic 200, a 401 with `WWW-Authenticate` and an authenticated 200. Test a viewer POST and expect 403. Repeat an operator’s scan status request with a different operator account and expect 404.

## Network boundary

Set the following on the service. Each list is comma-separated. Invalid values prevent startup.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORTAL_VALIDATOR_SECURE_MODE` | `false` | Set to `true` to require access control. A configured users file with security disabled fails startup. |
| `PORTAL_VALIDATOR_USERS_FILE` | Unset | Required in secure mode. Points to the mounted UTF-8 document. |
| `PORTAL_VALIDATOR_ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Exact HTTP Host names or addresses without ports, schemes, paths or wildcards. |
| `PORTAL_VALIDATOR_ALLOWED_CIDRS` | `127.0.0.0/8,::1/128` | Allowed client networks. Use an individual /32 or /128 whenever practical. |
| `PORTAL_VALIDATOR_TRUSTED_PROXY_CIDRS` | Empty | Actual TCP peers authorized to assert the original client IP and HTTPS scheme. |

Use HTTPS for remote connections. Direct HTTP is restricted to a loopback peer with a local Host. A Docker port mapped to the host’s loopback interface may still reach the container from a bridge IP. In that case use local TLS or a dedicated TLS-terminating reverse proxy. Do not weaken the transport check or trust an entire shared container subnet.

Keep `--no-proxy-headers` on Uvicorn so the application sees the true socket peer. Limit backend access to the designated ingress using firewall rules or Kubernetes NetworkPolicy. A trusted proxy must preserve the external `Host` and port and **overwrite** `X-Forwarded-For` with one canonical client address and `X-Forwarded-Proto` with `https`. Appended chains are rejected. The trusted proxy list controls peers and the client allowlist applies separately to the asserted client IP. Secure the proxy-to-backend hop with a private link or transport encryption.

For example, given a single gateway at `10.1.2.4` serving `portal.example.test` to client subnet `192.0.2.0/24`, use the following values after replacing the example addresses with measured deployment values.

```sh
export PORTAL_VALIDATOR_ALLOWED_HOSTS=portal.example.test
export PORTAL_VALIDATOR_ALLOWED_CIDRS=192.0.2.0/24
export PORTAL_VALIDATOR_TRUSTED_PROXY_CIDRS=10.1.2.4/32
```

Reject plaintext traffic at the edge before clients send credentials. An application rejection cannot undo exposure on a plaintext link. Configure egress separately for intended target networks, DNS resolvers, monitoring endpoints and status providers.

## API limits and audit evidence

Browser POSTs must be same-origin. If supplied, `Origin` must exactly match the request scheme, host and port, and `Sec-Fetch-Site` must be `same-origin`. Non-browser clients can omit both. Send nonempty POSTs as `application/json`. The API enforces a 1 MiB body limit including streamed bytes and a 15-second body read deadline. Empty cancellation POSTs remain supported. Supported methods are GET, HEAD and POST subject to route availability.

Eight failed or pending credential checks in 60 seconds per client address produce HTTP 429 on further attempts. Each worker limits concurrent expensive password checks to four. The process keeps only a keyed fingerprint of each successfully verified credential for frequent dashboard polls. Use ingress-level rate limiting and request timeouts across replicas. The per-process guard cannot provide a cluster-wide quota.

With `LOG_LEVEL=INFO`, collect structured `DASHBOARD_AUDIT` events for successful and denied requests. They contain the authenticated account identifier or `anonymous`, role, method, router template where available, outcome, HTTP status, timestamp and authorized scan ID where applicable. The liveness probe is excluded. Submitted usernames on failed authentication, raw URLs, request bodies, headers, cookies, proxy data and credential material are excluded. Disable raw server access logs and configure equivalent redaction on gateways. Restrict audit log access, retention and export at the deployment boundary.

Basic authentication has no application logout or multi-factor challenge. Use a dedicated browser profile and close it after use. Deploy an identity-aware gateway where organizational rules require centralized revocation, single sign-on or multi-factor authentication. Keep the backend access controls and proxy trust checks enabled.

Run `python -m pytest -q tests/test_dashboard_auth.py` for the credential, role, ownership, proxy, request-limit and audit regressions. The Chromium test starts a loopback Uvicorn server and exercises a real dashboard sign-in. It skips if Playwright Chromium is unavailable.
