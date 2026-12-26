# Real User Browser

Run a repeatable journey on the operator's workstation or a dedicated test host. Each run launches a fresh browser with an isolated, nonpersistent context. The local runner has no HTTP endpoint, session upload or connection to a preexisting profile. For a page you already have open, see the [companion](../companion/README.md).

Use the project's Python environment with its pinned Playwright release. Check the inventory on the machine where the journey will run. The dashboard shows the scanner host's inventory. A Linux container or WSL process cannot use browsers in the Windows desktop profile.

```sh
python -m app.journeys --list-browsers
python -m app.journeys journey.json --browser chromium --output report.json
python -m app.journeys journey.json --browser brave --browser-fallback --headless --output background.json
```

The inventory checks for eligible executables without running them. Availability at launch still depends on versions, OS libraries and display access. A browser that is missing or fails to start leaves all steps untested. Add `--headless` or set `"headed": false` for unattended checks. The default is headed. Interactive sign-in requires a graphical desktop and headed mode.

| Browser option | Driver and discovery scope |
| --- | --- |
| `chromium` (default), `firefox`, `webkit` | Playwright-managed Blink, Gecko and WebKit builds for the installed driver. WebKit results cannot establish Safari behavior. |
| `chrome`, `msedge` (also `edge`), `brave` | Blink adapters for standard desktop installations. Only local, non-elevated Windows journeys also check user installations. |
| `opera`, `vivaldi` | Experimental Blink adapters for known paths. Validate the specific product and version before relying on it. |
| `auto` | Select the first launchable Blink adapter in catalogue order, starting with managed Chromium. |
| System Firefox and Safari | Inventory entries for a potential companion workflow. The runner cannot launch these products. |

An explicitly selected product stays pinned unless you pass `--browser-fallback` or set `"browser_fallback": true`. Alternatives must use the same Playwright engine. Automatic choice and fallback stop at the first successful browser launch. Access barriers, HTTP errors and application results never trigger substitution. Inspect `browser_identity.actual`, `rendering_engine`, `attempts` and `fallback` before interpreting results. The version is the value reported by the driver and may identify a shared engine. The original `browser` field preserves the request.

Omitting `--output` writes JSON to standard output. File output requires a new path. The runner opens the target first, then performs the listed actions in order.

## Example search and SPA journey

Replace the example origin, selectors and API path with those of an authorized portal. Use non-sensitive test input.

```json
{
  "target": "https://portal.example/home",
  "browser": "chromium",
  "steps": [
    {"action": "fill", "selector": "#query", "value": "sample"},
    {"action": "click", "selector": "#lookup"},
    {"action": "wait_for", "selector": "#ready"},
    {"action": "scroll", "pixels": 480},
    {"action": "links"}
  ],
  "assertions": [
    {"kind": "http", "path": "/home", "expected_status": 200},
    {"kind": "dom", "path": "/home#/overview", "selector": "#ready", "contains": "Dashboard loaded"},
    {"kind": "api", "path": "/api/summary", "expected_status": 200},
    {"kind": "json", "path": "/api/summary", "json_pointer": "/ok", "equals": true},
    {"kind": "response_time", "source": "api", "path": "/api/summary", "max_ms": 2000}
  ]
}
```

| Action | What it checks |
| --- | --- |
| `goto` | Open an origin-relative `path` beginning with a single slash. |
| `wait_for` | Wait for a visible CSS `selector`. |
| `fill` | Enter a non-sensitive `value` into a text, search or textarea control identified by `selector`. |
| `click` | Check the visible control and action label before clicking it. Submit buttons require a same-origin GET form. |
| `scroll` | Issue a wheel gesture with signed `pixels` from −4000 through 4000, excluding zero. |
| `links` | Check a bounded sample of distinct same-origin links with HEAD. External, credential-bearing, fragment and action links stay untested. A 405 or 501 leaves the link unverified. |
| `login` | Wait for the operator to sign in and for the configured success `selector` to appear on the target origin. |

Actions record execution and rendered readiness. Add assertions for the expected business result. For example, a completed click alone cannot establish that search returned the right results. API checks observe requests the application made. An unobserved endpoint stays `NOT_TESTED`. JSON inspection is bounded and may be unavailable for encoded or unknown-sized responses.

## Authentication and network boundaries

For manual login, configure one login step immediately after the sign-in page and add `--allow-login` when running the command. Inspect the address in the visible browser before entering credentials. The program waits for the success selector and never fills passwords or one-time codes. Use a success marker that appears only after sign-in.

```json
{
  "target": "https://portal.example/signin",
  "login_endpoints": ["https://portal.example/login"],
  "steps": [
    {"action": "login", "selector": "#signed-in"},
    {"action": "goto", "path": "/reports"},
    {"action": "wait_for", "selector": "#report-ready"}
  ]
}
```

GET, HEAD and OPTIONS are permitted within scope. POST is permitted only during an explicitly confirmed login window, from the same origin as an exact configured HTTPS authentication endpoint in the main frame. Login origins are available for that window. Other writes, WebSockets and secondary windows are blocked. The control and URL checks reject recognized destructive actions. An application can still give a harmless-looking GET or a script side effects. Use read-only accounts and controlled test data.

For an operator-authorized gateway, `monitoring_profile` selects an exact-origin entry in the operator's `MONITORING_PROFILES_FILE`. The runner uses its environment-backed headers and optional readiness selector. Keep secrets out of the journey JSON, URLs, form values and selectors. Add only required, trusted asset origins to `resource_origins`. Every destination passes port and address policy and a per-run DNS-pinned proxy. Private network access requires explicit `allow_private_networks`. Loopback and metadata addresses remain denied. Maintain OS-level network isolation for untrusted sites.

Certificate verification remains enabled. Playwright Firefox and WebKit inspect responses through the driver's request API, which uses the Node trust store. A private CA must be trusted by the driver, for example through `NODE_EXTRA_CA_CERTS` before startup. These engines buffer transfers, follow only explicit GET document navigations or same-origin read-only resource redirects, and refuse POST redirects. Use a Chromium-based channel for a login flow requiring native redirect handling. A challenge stops automatic actions. The runner has no challenge solver, fingerprint modifications, retry loop or imported clearance cookies. The temporary Firefox profile disables implicit browser UI favicon requests that can occur outside page instrumentation.

## Limits and evidence

The defaults allow 50 actions, 300 request admissions, 10 browser redirects, 10 sampled links, and at least 80 ms between HTTP starts per host. The corresponding settings are `max_requests`, `max_redirects`, `max_links` and `min_request_interval_ms`. The action limit is fixed. `step_timeout_ms`, `login_timeout_ms` and `total_timeout_ms` default to 15,000, 90,000 and 180,000. The total budget includes browser startup and manual sign-in.

The report contains per-step evidence, assertion outcomes, HTTP status counts by traffic type, policy denials, uncaught JavaScript error and console counts, and available browser navigation timings. SPA steps may share document-level timings. Accessibility checks cover document language, title, missing alternative text and simple control or link naming. They are a limited screen for common defects. They cannot certify accessibility compliance. The report omits page text, selectors, typed input, raw headers, response bodies, session material and exception messages. Protect the report since assertion endpoint patterns can reveal internal structure.

| Exit | Meaning |
| --- | --- |
| 0 | `PASS` or `WARNING`. Review the warning evidence. |
| 1 | `FAIL` from an observed failure or assertion mismatch. |
| 2 | `RESTRICTED` or `INCONCLUSIVE`. Review barriers, policy limits, unavailable evidence and untested steps. |
| 3 | Invalid input, missing profile or unavailable output path. |

Coverage counts steps including the initial open. A blocked or interrupted action leaves subsequent actions untested. A successful assisted login preserves the earlier restricted sign-in observation.
