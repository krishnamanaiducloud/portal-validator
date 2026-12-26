# Endpoint assertions

Use the optional **Endpoint assertions** field in the dashboard, or supply the
same array as the `assertions` property of a scan or headed journey. Each check
uses the browser's existing traffic or rendered page. Adding an assertion
doesn't visit an endpoint, replay a request, grant access or authorize a POST.

For a dashboard that loads its data from `/api/summary`, use these checks.

```json
[
  {"kind": "http", "path": "/dashboard", "expected_status": 200},
  {"kind": "api", "path": "/api/summary", "expected_status": 200},
  {"kind": "json", "path": "/api/summary", "json_pointer": "/ready", "equals": true},
  {"kind": "dom", "path": "/dashboard", "selector": "main > #result", "contains": "Ready"},
  {"kind": "response_time", "path": "/api/summary", "source": "api", "max_ms": 1500}
]
```

## Matching

Use up to 50 checks. Each path defaults to `/` and must be an exact,
origin-relative path on the target's scheme, hostname and port. The request
path matches regardless of query values. Wildcards, full URLs, query strings,
percent escapes and dot segments are rejected. A DOM path can include a hash
route such as `/home#/overview`. A plain DOM path matches the document regardless
of the active fragment. API rules observe main-frame fetch and XHR responses
throughout the scan, including requests triggered by a journey step. They
default to GET and also accept `"method": "HEAD"` or `"method": "POST"`.

| Kind | Evidence and options |
|---|---|
| `http` | Top-level GET response for this path. `expected_status` defaults to 200. Redirect statuses refer to the response at the configured path. |
| `api` | Observed API status. `expected_status` defaults to 200. A successful status with HTML in place of an API response remains untested. |
| `json` | A successful, completed JSON API response. `json_pointer` is required. For example, `/items/0/name` selects the first item's name. Use `~1` for a slash in a key and `~0` for a tilde. Omit `equals` for an existence check. Supplying a scalar, including null, compares both value and type. |
| `dom` | The first matching element must be visible after readiness. Use a simple CSS selector such as `#result` or `[data-ready=yes]`. Optional `contains` checks for literal, case-sensitive visible text. Rechecking the same document and rule updates the previous result. |
| `response_time` | Set `max_ms` from 1 to 600000. The default source is `document`. Use `api` for a fetch or XHR. A successful response must finish within the limit. The measurement uses Playwright responseEnd, or elapsed request-to-finished callback time when the engine omits it. The latter includes browser interception and scheduling overhead. |

## Interpreting evidence

`assertion_results` lists one result per rule in input order. Journey reports
use `assertions`. Each row contains a generated ID, kind, sanitized endpoint,
method, outcome, reason and observation count. HTTP status and timing are
included when available. `timing_source` identifies `PLAYWRIGHT` or `OBSERVER`.
The scan's `assertion_summary` counts each outcome separately.

- **PASS** requires matching evidence for every evaluated occurrence.
- **FAIL** means a verified mismatch, such as a missing element on a ready
  page, an incorrect status or an exceeded latency threshold. An observed
  mismatch takes precedence over later successes.
- **NOT_TESTED** covers missing requests, inaccessible content, incomplete
  evidence and observation limits. A 401, 403, 429 or challenge response
  cannot pass an assertion, even if configured as the expected status.
  A global login or challenge barrier withholds incidental matches.

Keep credentials and personal data out of assertion definitions. Only use
non-sensitive fields. The observer emits no response body, expected value,
selector, raw DOM text or query string. JSON checks accept identity-encoded
`application/json` and `+json` responses with known sizes up to 128 KiB each
and 1 MiB in total. Compressed or unbounded bodies stay untested. The observer
limits work to 256 observations per check and 16 simultaneous response reads.
The scan deadline still applies.
