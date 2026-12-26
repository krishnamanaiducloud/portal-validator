# Select and compare browsers

The dashboard shows candidates on the **scanner host**. A service running in a Linux container can see only the browsers installed in that image. To inspect your workstation, run `python -m app.journeys --list-browsers` there. To use an existing authorized browser session, [pair the companion](../companion/README.md) in that same profile.

## Run a scan

1. Expand **Browser & independent checks**. The dashboard queries `GET /api/browsers` and refreshes the list when reopened. Inventory results can be cached for up to one minute. Detection means an eligible executable was found. Launch, display and site compatibility are verified separately.
2. Choose a product. **Automatic · Blink** tries the managed Chromium build first, then eligible Blink installations. Specific choices stay pinned by default. **Allow a compatible fallback** permits another product of the same engine only when the selected executable is unavailable or fails to start. No access decision, response or navigation error ever triggers a browser switch.
3. Use a permitted target and the fewest necessary requests. Start with a single page and a stable, application-specific marker. Use a separate scan for each browser. Check that the actual product in the report is the product you intended to test.

| API product | Playwright engine | Rendering family | Scope |
|---|---|---|---|
| `chromium`, `chrome`, `msedge`, `brave` | chromium | Blink | Eligible managed build or a recognized system installation. User-local Brave may be available only to the [journey runner](real-user.md). |
| `opera`, `vivaldi` | chromium | Blink | Experimental paths. Neither product was validated in this environment. |
| `firefox` | firefox | Gecko | Playwright Firefox. Use a compatible extension for an existing browser tab. |
| `webkit` | webkit | WebKit | Playwright WebKit. Native Safari remains untested. |
| `auto` | Defaults to chromium | Same as the chosen engine | First launchable candidate, in catalogue order. |

Existing `browser_engine` requests work unchanged. Explicit product and engine must agree. For example, send the following body to `POST /api/scans` after substituting a target you are permitted to check.

```json
{
  "target": "https://portal.example.org/",
  "browser_product": "firefox",
  "browser_fallback": false,
  "check_accessibility": true,
  "max_pages": 1,
  "check_links": false,
  "assertions": [{"kind": "dom", "selector": "main[data-ready]"}]
}
```

Server scans use headless contexts. The API accepts no executable path, browser flags, debugger connection or desktop profile. The local runner supports visible windows and assisted sign-in. Browser selection does not grant access to another destination, identity or private address. The network relay, redirect policy, credential scope, read-only checks and time budgets apply independently.

## Compare reports

After the first scan select **Add this run**. Keep the configuration and credentials identical, select another browser and run again. Add the second result. The dashboard holds up to eight job IDs in memory and clears them on request or when you leave. The comparison endpoint only reads retained jobs. It never repeats a login, submits a form or calls a target.

API clients post `{"scan_ids":["<first UUID>","<second UUID>"]}` to `/api/browser-comparisons`. The service verifies job visibility, matching ownership, distinct IDs, terminal reports and a process-private keyed comparison of the request inputs. The equality check includes credentials and normally hidden assertion fields. A named session profile can change between runs, so a matching profile name cannot prove identical session state. Use fresh runs from the same worker. A 404 may mean a missing, expired or inaccessible job. A 409 indicates a pending job or mismatched scope.

- Inspect `checks.browser.identity` for the requested product, launch attempts, actual product, driver-reported version and fallback. The reported version can be the underlying Chromium version. Two runs on the same fallback browser count as one tested product.
- An access restriction rules out a compatibility conclusion. An independent health endpoint can fail separately. Insufficient evidence and multiple-view summaries have no browser-specific verdict.
- A possible compatibility difference requires two distinct tested products, matching visible final URL and HTTP status, a single verified page per run and a DOM-only assertion difference. Varying content, time, session state and feature flags can still explain the result. A shared error or failed check is evidence to investigate. It does not identify a root cause.
- Accessibility checks run only after page readiness, examining up to 1,000 candidate elements per view. They flag possible missing language, title, image alternatives and accessible names. A timed-out or skipped measurement has no findings count. This advisory review omits assistive technology testing, contrast, keyboard use, shadow trees and full WCAG evaluation. It does not change availability.

For endpoint-specific comparisons, keep the [assertion order](assertions.md) fixed. The summary numbers failed assertions from one. Consult the protected per-run report for API events, blocked resources, script errors, performance and route details. The summary omits target URLs, source text and credentials.
