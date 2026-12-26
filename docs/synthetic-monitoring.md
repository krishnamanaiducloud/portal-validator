# Continuous synthetic monitoring

The validator can run independent, read-only journeys against operator-selected pages while the service is running. Use a trusted single-instance deployment with a private local volume for history. Enable [dashboard authentication](auth.md) for shared deployments. Legacy open mode permits unauthenticated access. The API exposes observations and normalized endpoints. It cannot change the schedules.

## Configure checks

Optionally set `browser_product` on a monitor to a specific [scanner browser](browser-comparison.md).
Changing it starts a separate history series. Omitting the field preserves existing Chromium
history. Use a fixed product for comparable availability over time. Missing browsers leave
the page untested. An automatic browser selection can vary across host updates.

Mount a read-only JSON file and point `SYNTHETIC_MONITORS_FILE` to its path. Set `SYNTHETIC_HISTORY_DB` to an absolute SQLite filename such as `/history/monitors.db`. Its parent directory must exist and be writable only by the validator account. Use a persistent volume and keep the container root read-only. An invalid monitor, missing profile or unusable database stops startup with a generic error. An unset monitor file disables the scheduler.

```json
[
  {
    "name": "course-catalog",
    "target": "https://courses.example.org/catalog",
    "monitoring_profile": "courses",
    "interval_seconds": 300,
    "timeout_seconds": 30,
    "open_after": 3,
    "recover_after": 2,
    "retention": 1000,
    "assertions": [
      {"kind": "http", "path": "/catalog", "expected_status": 200},
      {"kind": "dom", "path": "/catalog", "selector": "main[data-ready]"},
      {"kind": "json", "path": "/api/catalog", "json_pointer": "/available", "equals": true},
      {"kind": "response_time", "source": "api", "path": "/api/catalog", "max_ms": 1500}
    ]
  }
]
```

Only `name` and `target` are required. Remove `monitoring_profile` for a public page. Supply an [exact-origin profile](../README.md#validate-an-authorized-protected-site) for authorized HTTPS monitoring. Never put secrets in a name, target, assertion or report. Do not monitor transaction URLs or use an identity with write access. Query strings, fragments, embedded credentials and recognized action paths are refused. Private destinations additionally require `allow_private_networks` and the existing network checks. Use network-level egress controls for the deployment.

Each configuration supports 1–50 unique monitors. Intervals of 15–86400 seconds apply after the previous check finishes. Timeouts are 5–120 seconds. Each monitor runs one Chromium page through the same admission limits and network policy as interactive scans. Scheduled runs disable crawling, automatic POST approvals, session renewal, third-party status checks and probe retries. They do not drive interactive logins. A per-series SQLite lease prevents overlapping workers on one local database. After a crash, a lease can delay a new observation by up to the configured timeout plus 30 seconds. There is no catch-up or sampling when the service is off.

## Inspect and interpret results

Open **Synthetic monitoring** on the dashboard. Choose a monitor and refresh to retrieve new results. The API offers `GET /api/monitors` and `GET /api/monitors/{name}?limit=100`. The latter returns the last 1–1000 samples in reverse time order, endpoint pass counts, and up to 100 incidents with open incidents first. Times are UTC. The overview uses the latest 100 samples. A stale schedule keeps historical data and shows `STALE` once the latest result is older than two intervals plus the timeout.

| Observation | Interpretation |
|---|---|
| UP or DEGRADED | The page was observed and available. Inspect warnings for degraded runs. |
| DOWN | There is evidence of an application failure or assertion mismatch. |
| UNREACHABLE | Transport checks failed and the page could not be evaluated. Application health remains a separate metric. |
| RESTRICTED | Access was denied or challenged. Content behind the restriction remains unverified. |
| UNKNOWN | Required evidence is absent, an endpoint was untested, or the monitor itself encountered an error. |

Availability is the share of conclusive samples that were UP or DEGRADED. Coverage divides conclusive samples by all collected samples. No conclusive samples yields a null availability. These are sample counts. Missed periods are not extrapolated into time-based uptime.

An availability incident opens after `open_after` consecutive DOWN or UNREACHABLE samples. A separate coverage incident opens after consecutive RESTRICTED or UNKNOWN samples. Availability recovers only after `recover_after` consecutive available samples. Coverage recovers on consecutive conclusive samples. Each threshold ranges from 1 to 20. Incidents are recorded locally without outbound notifications.

History retains 20–10000 observations per configuration, with a similar bound on closed incidents. Changing a monitor definition starts a separate series after restart. Old series remain on disk. Back up or rotate the private database according to your retention policy. Use a new file to start a fresh history. External identity rotation does not change the schedule fingerprint.
