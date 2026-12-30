# Portal Validator

## Portal Validator 1.13.15.6-patched

The production release runs headless Chromium 159.0.8154.112 on Linux AMD64.
It checks authorized websites and endpoints, reports access restrictions separately
from application failures and keeps monitoring history with a single writer.

[Download the release](https://github.com/krishnamanaiducloud/portal-validator/releases/tag/v1.13.15.6-patched) ·
[Install and verify](docs/installation.md) · [Changelog](CHANGELOG.md)

```sh
docker pull --platform linux/amd64 docker.io/mohankrishna999/portal-validator@sha256:6d35be34cdfcc503cbabdcd842395283ba0057dc3f16478833e98e75c46f80ab
```

## Supported platforms

| Browser or environment | Status for this release | Validated scope |
| --- | --- | --- |
| Linux AMD64, Chromium 159.0.8154.112 | Production | Hardened container, secure dashboard and API, configured monitoring. Verified with Docker under WSL2 and a local Kind cluster. |
| Windows Chrome 159, Edge 159, Brave with Chromium 159 | Companion only | User-initiated delivery from temporary profiles to a paired dashboard on controlled pages. |
| WSL development environment | Experimental | Playwright 1.66.1 with Chromium 161, Firefox 162 and WebKit 27.2. Separate from the production image. |
| Native Firefox 162, Opera 142 and Vivaldi 8.3 | Experimental | Limited local companion checks. Automated Vivaldi navigation is excluded. |
| Native Safari, ARM64, OpenShift rollout, debug service and retired multi-engine image | Unsupported | Outside this release. WebKit tests do not qualify Safari. Emulation does not qualify native ARM64. |

## Known limitations

- An authorized companion observation covers one view. It cannot convert a blocked
  scan into a pass or establish site availability. Udemy had no permitted session
  for the final review. The previous homepage check validated 0 of 1 pages.
  Current content coverage remains unknown.
- Host standby interrupted an earlier image's endurance run after 148 complete
  batches. Neither 24-hour load nor 72-hour stability was established. This
  release makes no long-term memory or high-availability guarantee.
- The unpacked companion requires a user action and the paired dashboard in
  the same profile. It has no browser-store signature. Only the production
  container and chart are intended for service deployment.

## Choose a validation mode

- **Dashboard scan** checks an authorized target on demand. Expand **Browser & independent checks**
  to add [HTTP, API, JSON, DOM or timing assertions](docs/assertions.md).
- **[Real User Browser](docs/real-user.md)** runs an isolated headed or headless journey.
  Run `python -m app.journeys --list-browsers` on the workstation, then select an installed
  product. Interactive sign-in requires a visible browser. For an existing session use
  the [browser companion](companion/README.md). Pair it once to send user-initiated
  observations to a dashboard tab. Local observations stay separate from scan coverage.
- **[Continuous synthetic monitoring](docs/synthetic-monitoring.md)** runs operator-approved,
  read-only checks on a schedule, persists availability and incident history, and reports
  individual endpoint results. It is disabled until configured.

For a shared deployment, configure [dashboard roles and network boundaries](docs/auth.md).
Direct application starts remain open by default for isolated development.
The [Helm chart](charts/portal-validator/README.md) requires credentials.

## Check a website or internal portal from this source tree

1. Enter a hostname or an HTTP(S) URL and leave **Routes & navigation** enabled.
   Bare names use HTTPS. For an approved private network, enable **Allow approved
   private network destinations** and run the validator where the host resolves
   and is reachable. Choose the site's authorized authentication method if required.
2. Under **Additional pages**, optionally include the site's public `/sitemap.xml`
   or enter paths and URLs that are missing from navigation, one per line.
   These sources run only after the landing page is accessible. Relative paths
   resolve against the final landing URL. Add other authorized hosts explicitly.
3. Set limits appropriate for the site. Defaults are 500 pages and views, 10
   levels deep and 30 minutes overall. Run validation, then select **Failed**,
   **Blocked**, **Warnings** or **Unverified** to review the affected URLs.
   Search by URL or HTTP status and use **Inspect** for details.

| Page outcome | Meaning |
| --- | --- |
| Passed | The rendered page passed the configured checks. Missing security headers alone do not prevent a pass: they are site-wide advice, still listed on each page and in `security_recommendations`. |
| Warnings | The page loaded with a problem of its own, such as an uncaught script error, a broken image or script, or a failed optional API call. The reason names the most telling one. |
| Failed | A check failed, such as HTTP 404 or 500, a TLS error, a blank screen or a missing-page message returned with HTTP 200. A loaded page that stays empty for `blank_page_grace_ms` (default 3000) is reported as `BLANK_PAGE` without waiting for the route timeout. |
| Blocked | Access, sign-in or an automated-browser challenge prevented validation. |
| Unverified | The page could not be verified, including pages skipped because a limit was reached. |
| Out of scope | The link points outside the approved crawl hosts. |

The JSON download includes `summary.page_outcomes` and a `page_outcome` and
`page_outcome_reason` on each `route_inventory` entry. If the starting page
cannot be validated, `start_page` records the outcome separately and there
are zero validated application routes. If the starting page does not answer
in time during a scan without sign-in, the report keeps the
`AUTHENTICATION_TIMEOUT` category for compatibility, but the advice and the
dashboard describe it as a site timeout.

### Read the independent checks

Open **Browser & independent checks** to choose an engine and tune probes.
The [browser guide](docs/browser-comparison.md) covers scanner inventory, fallback,
same-target comparisons, browser identity and platform-specific limits.
The JSON report includes `checks` and `health_metrics`. When a challenge stops
page discovery, the scan can finish as `PARTIAL` with useful network evidence.

| Metric | What it measures |
| --- | --- |
| Connectivity | DNS, TCP, verified TLS for HTTPS and an anonymous HTTP response. Even a 403 proves the server answered. |
| Application health | Tested pages and any configured health endpoint. A challenge alone leaves this `UNKNOWN`. |
| Content accessibility | Counts of accessible, blocked and unverified views. A successful health endpoint cannot make a blocked view accessible. |
| Validation coverage | Tested passes, warnings and application failures divided by known in-scope views. Skipped pages, blocked views and transport failures receive no credit. Total site coverage stays unknown. |

The anonymous probe records each allowed redirect and its status. HTTP 301 is a
permanent redirect and 302 is temporary. HTTP 401 requires authentication,
403 is forbidden, 404 is missing, 429 is rate limited and 5xx is a server error.
A [Cloudflare challenge header](https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/)
(`cf-mitigated: challenge`) takes precedence, even on a 200. The validator also
checks for interstitial content. A normal 200 still needs page readiness checks.

The optional status check uses [Udemy's public status feed](https://status.udemy.com/api/v2/status.json)
for `udemy.com` and `www.udemy.com`. A successful fetch and the provider's incident
indicator are separate. Neither changes page verdicts. Disable it with
`check_service_status: false`. Other sites can use an operator-configured
HTTPS Statuspage feed.

The API defaults to `browser_engine` = `chromium`, `probe_timeout_ms` = 5000
(250–60000), `probe_retries` = 1 (0–3) and `min_request_interval_ms` = 250
(0–60000). Retries cover transient probe transport errors. HTTP responses,
including 429 and challenges, trigger no probe retries. The interval spaces
probe and main-document starts per host within one worker. It does not throttle
every asset or coordinate replicas. The scan deadline also bounds these checks.
The anonymous probe follows at most `max_redirects` hops, capped at 20.

### Validate an authorized protected site

For a view already open in your own browser, use the
[browser companion](companion/README.md). Its observation stays local,
applies only to the active view and adds no server scan coverage.

For recurring operator-approved scans, mount a read-only JSON file, set
`MONITORING_PROFILES_FILE` to its path and supply the referenced environment
variable through the validator's secret store. This example uses a fictional site.

```json
{
  "courses": {
    "origin": "https://courses.example.org",
    "header_env": {"X-Monitor-Token": "COURSES_MONITOR_TOKEN"},
    "readiness_selector": "main[data-ready]",
    "health_path": "/health",
    "status_url": "https://status.example.org/api/v2/status.json"
  }
}
```

Choose **No authentication** and enter `courses` in **Monitoring profile**, or
submit `{"target":"https://courses.example.org/","monitoring_profile":"courses"}`.
Enable [dashboard authentication and access controls](docs/auth.md) before
mounting profiles. Secure mode restricts profile use to administrators.
In legacy mode anyone with access can request a configured profile by name.
Use a read-only identity. Its headers
are limited to the exact HTTPS origin, including the port. Redirects from
that origin to another origin are denied. Anonymous probes and status feeds
receive no profile headers. Each field after `origin` is optional.

The health check makes one GET without redirects. A complete 200 JSON response
with `status` set to `ok`, `up` or `healthy` passes. A 5xx or explicit `down`,
`unhealthy` or `error` fails. Denials, challenges and ambiguous bodies leave
the endpoint unverified. See the [isolated WAF test](tests/waf_lab/README.md).

### Large public websites and CDNs

Sites can serve a challenge to some clients and allow others. A CDN name or a
403 alone does not identify a challenge. The validator records restricted access
and leaves protected content untested.

Page assets are loaded as follows. Pages themselves are only crawled within the
approved hosts, and every asset request is read-only (GET/HEAD) and still passes the
port and private-network policy.

| Asset host | Default | Setting |
| --- | --- | --- |
| The scanned host and approved portal hosts | Loaded | — |
| The site's own domain, such as `images.cdn.edx.org` for `www.edx.org` | Loaded | `same_site_resources` |
| Hosts listed in *Resource hosts* | Loaded | `resource_hosts` |
| Any other domain: a CDN such as `cloudfront.net` or `udemycdn.com`, fonts, analytics | Blocked | **Load third-party resources** (`allow_third_party_resources`) |

Many public sites need their third-party CDN to work at all: with it blocked,
Coursera's tabs and menus do not respond. Enable **Load third-party resources**
for such sites. A blocked asset is recorded as `blocked_by_validator`, and Chrome's
console echo of that block is not counted as a console error of the page.

Tabs and menus on such sites are handled as follows:
- A tab whose `aria-controls` names an element that does not exist is accepted
  when it becomes selected and the page content changes. A tab that changes
  nothing still fails.
- A tab that an earlier activation removed (a list that exists only while another
  tab is selected) is found again by reloading its page once.
- A menu button covered by an overlay such as a cookie banner is skipped after
  2 seconds and counted as unresolved. The validator never accepts or dismisses
  consent banners.

The crawler can check only discoverable pages within its configured scope,
session and budgets. A complete queue cannot prove that an unlinked page exists
or that all user roles were tested. Review coverage before relying on the results.

## Helm installation

Prepare the credential Secret, trusted CA ConfigMaps and private namespace
using the [installation guide](docs/installation.md). The chart pins the verified public image by digest. Offline users can preload this same image and set `image.pullPolicy=Never`.

```sh
helm upgrade --install portal-validator oci://registry-1.docker.io/mohankrishna999/portal-validator-helm \
  --version 1.13.17 --namespace portal-validator \
  --set-string image.repository=docker.io/mohankrishna999/portal-validator \
  --set-string image.pullPolicy=IfNotPresent --wait --timeout 5m
```

## Docker Hub release on December 23, 2026

The Linux amd64 images below are the previously published builds. They predate the current access controls.

| Image | SHA-256 digest |
| --- | --- |
| `mohankrishna999/portal-validator:1.13.15.5-patched` | `1ac08bb564f0859b0d116d6d294b816833c62d1fb41b3ce0c3f23a5c6f2137b1` |
| `mohankrishna999/portal-validator:1.13.15.5-patched-debug` | `81e8beece8ad6d9be430b5ea02001e9cbdc05565f657f69cff9de976c3b3c146` |

**Avoid both `1.13.15.4-patched` variants.** A later SQLite change removed a
runtime check in the initial backport. Both replacements include the restored
FTS5 guard and 12 other upstream changes in `3.55.0_p2-r0`. The prior
`1.13.15.3-patched` pair remains available for emergency rollback with known
findings of **16/51/51/59** per variant.

Both replacement images returned **0/0/0/0**. The 1,236 tests passed, including
the popup test synchronized with Chromium's hash-change event. Both variants
passed strict TLS hostname, cookie, health, log-redaction and shutdown checks
under a read-only filesystem and an arbitrary UID with Chrome 159.0.8154.112.
The earlier OpenVEX statement for CVE-2026-19552 remains withdrawn. A trusted
CA bundle alone does not verify the server's hostname.

Counts cover Trivy, Grype on the image, Grype on the Syft SBOM and Grype on all layers, in that order.

<!-- image-review-2026-12-18 -->
## Earlier builds from December 18, 2026

- Local only `mohankrishna999/portal-validator:1.13.15.4-patched` at `sha256:ce89957fc56376a54eb719a9c6120302ea3afd98e03fe9431852462b9563d36f` with 0/7/7/11 matches.
- Local only `mohankrishna999/portal-validator:1.13.15.4-patched-debug` at `sha256:8520b56f7e5aeef4dae8b5b850b67684e79403525bd4d879b241975a1b0c9776` with 0/7/7/11 matches.

Chrome and headless shell 159.0.8154.112 and Playwright Node 26.15.1 passed browser rendering, CA hostname verification, cookie and health checks in both builds. Python and glibc matches block publication. Counts are Trivy image, Grype image, Grype on the Syft SBOM and Grype all layers, in that order. No new image was pushed.
<!-- end image-review-2026-12-18 -->


Portal Validator is a read-only browser health validator with optional authentication for public,
private, and authenticated portals. It follows real browser redirects,
classifies authentication outcomes, crawls a controlled portal scope, and
reports load, TLS, HTTP, console, resource, performance, and security-header
results without disabling certificate verification.

See [1.13.9 navigation outcomes, dialogs and scope reporting](docs/RELEASE-1.13.9.md),
[1.13.8 auto-loaded read-only POSTs and session renewal](docs/RELEASE-1.13.8.md),
[1.13.7 linked pages, notifications and profile views](docs/RELEASE-1.13.7.md),
[1.13.6 query-addressed sub-tabs and POST approval review](docs/RELEASE-1.13.6.md),
[1.13.5 corporate CA directory restored](docs/RELEASE-1.13.5.md),
[1.13.4 SSO route diagnosis, route states and dashboard](docs/RELEASE-1.13.4.md),
[1.13.3 renewal blocks no longer fail scans](docs/RELEASE-1.13.3.md),
[1.13.2 sortable tables and session renewal](docs/RELEASE-1.13.2.md),
[1.13.1 fast, fully configurable scanning](docs/RELEASE-1.13.1.md),
[1.13.0 authentication-first enforcement](docs/RELEASE-1.13.0.md) and the
[1.12.12 authentication policy review](docs/RELEASE-1.12.12.md) for
operator-approved destinations, endpoint restrictions and bounded bootstrap readiness.
See [1.12.11 regression verification](docs/RELEASE-1.12.11.md) for the
known-good discovery comparison, SPA fragment identity and source-document restoration.
See [1.12.10 release verification](docs/RELEASE-1.12.10.md) for authentication
configuration diagnostics, scoped view readiness and correlated API failures.
See [1.12.9 release verification](docs/RELEASE-1.12.9.md) for lazy Material/CDK
menus, nested SPA tabs, passive route retention and the historical regression audit.
See [1.12.8 release verification](docs/RELEASE-1.12.8.md) for build identity,
popup-owned view validation, request lifecycle races and explicit coverage dimensions.
See [1.12.7 release verification](docs/RELEASE-1.12.7.md) for authenticated SPA,
per-view API health, image checks and remaining coverage limitations.

Targets may be hostnames (`google.com`, `www.google.com`) or complete HTTP(S)
URLs. Bare hostnames default to HTTPS.

## Navigation, crawl, and network safety

Browser navigation and crawling intentionally have different boundaries:

- Main-frame HTTP/HTTPS redirects may cross origins for generic SSO flows.
- Every main-frame destination is parsed, DNS-resolved, and checked before it
  is allowed. Loopback, link-local, multicast, reserved, unspecified, and
  cloud-metadata addresses are blocked. Private addresses require explicit
  per-scan approval.
- Redirect chains are bounded, loop-checked, sanitized, and returned in the
  report.
- Semantic links, navigation roles, safe menus/tabs, and SPA history/hash routes
  are discovered in one browser context. Routes are crawled only on the original
  hostname, its equivalent `www` form, or explicitly approved portal hosts.
  `Include subdomains` expands the primary boundary using DNS-label matching;
  external links are reported but not crawled.
- Route identities use a configurable query policy and always remove tracking
  and known authentication parameters. Use an allowlist on sites with unbounded
  search, sorting or pagination combinations.
- Optional resource hosts allow only subresources, not recursive crawling.
- Scan-supplied Basic, bearer, and custom-header credentials default to the
  exact target host and are sent to another portal/API host only when that host
  is explicitly credential-approved. Credential, crawl, and resource scopes
  are independent. Browser cookie domain rules remain in effect.
- Normal validation permits GET, HEAD, and OPTIONS, plus POSTs the application
  issues by itself with read-only evidence (see below). PUT, PATCH, DELETE and
  every other unexpected mutating request are observed first, then blocked and
  reported as `READ_ONLY_MUTATION_BLOCKED`. Main-frame
  SSO form POSTs are handled separately: they are allowed only inside a detected
  authentication chain and every new destination still passes the network/SSRF
  policy.
- Only ports 80, 443, 8080, and 8443 are accepted by default. For internal
  portals on other ports, the operator sets `ADDITIONAL_ALLOWED_PORTS`
  (comma-separated, for example `3000,8000,9443`) in the validator's environment.

### Navigation outcomes

How a route was activated (`navigation_type`) and what observably happened
(`navigation_outcome`) are reported separately. The outcome comes from browser
evidence, never from target-specific rules:

| `navigation_outcome` | Evidence | Readiness used |
|---|---|---|
| `DOCUMENT_NAVIGATION` | A new main document loaded | Document plus rendered application readiness; a linked page outside the shell after the *Linked page grace* |
| `HISTORY_NAVIGATION` | `pushState`/`replaceState` route change without a document | Rendered view readiness |
| `HASH_NAVIGATION` | Fragment route change | Rendered view readiness |
| `IN_PAGE_ACTIVATION` | Tab, panel or navigation button changed selected state or visible content, URL unchanged | The activated panel's own content |
| `DIALOG_ACTIVATION` | A control opened the native/ARIA dialog or modal it references | The dialog's content; closed afterwards with Escape or its own close control |
| `OVERLAY_ACTIVATION` | A header popover (notifications, profile, help) opened its panel | The panel's content; toggled closed afterwards |
| `POPUP_NAVIGATION` | The activation opened a new tab or window | The new page's readiness, within scope |
| `IFRAME_NAVIGATION` | A view inside a same-origin frame | The frame's content |
| `EXTERNAL_NAVIGATION` | The destination is outside the scan scope | Not visited: listed as `SKIPPED_OUT_OF_SCOPE` (not a failure); add the host to *Portal hosts* to validate it |
| `NO_OBSERVABLE_CHANGE` | The control was activated and neither URL, selected state nor visible content changed (usually the view already shown) | Bounded by *UI activation timeout*; not a failure |
| `ACTIVATION_TIMEOUT` | The control's referenced panel/dialog never appeared, or the route budget ran out | Reported with `timeout_diagnostics`: expected vs observed outcome, failed phase, per-phase timings and budgets |
| `POLICY_BLOCKED` | The read-only or network policy blocked the navigation | — |

The summary's `discovery_metrics` reconcile raw discoveries, unique navigation
targets, merged duplicates and attempted, successful, failed, unchanged and
skipped activations; each metric's definition is included in the report. Two
controls with the same label but different destinations or ancestry remain
separate targets. Scope: the target host (and its `www` form), *Include
subdomains*, and explicitly approved *Portal hosts* are validated; everything
else is discovery-only.

### Passive API observation and read-only policy

For a shared GraphQL endpoint, enable **GraphQL queries only** on its explicit
host/path approval (`"graphql_queries_only": true` in administrator policy).
The syntax parser accepts queries but blocks mutations, subscriptions, malformed
operations and unverifiable persisted-query hashes. It inspects the operation in
memory only: payloads are never retained, logged or replayed. Endpoint approval
remains mandatory. Batches are limited to 20 operations and payloads to 64 KiB.

Route, API and resource tables paginate at 50 rows by default. Use **Rows per
page**, **Previous** and **Next**; filters/sorts apply to the entire inventory,
and exports retain all observations rather than just the displayed page.

Observed API Inventory is passive: it records safe metadata for every natural
browser request method, but it never probes, replays, retries, or transforms an
API call. Observation never implies permission. Unknown POST, PUT, PATCH,
DELETE, and other mutation-capable methods remain blocked before reaching the
target while their attempted method, sanitized host/path, route, and policy
outcome remain visible. Request/response bodies, headers, cookies, tokens, and
storage are never captured. Route totals and unique API totals are independent.

Authorized application owners may approve an exact POST + hostname + query-free
path for a logically read-only application request, session refresh, or
access-gate action. PUT, PATCH, and DELETE cannot be approved.
When an identifier varies, `path_pattern` may replace one or more complete path
segments with `{segment}`. Patterns must contain at least three segments and two
literal segments; globbing, `**`, prefix rules, and broad method rules are rejected.
Set `PORTAL_VALIDATOR_READ_ONLY_POLICY` to JSON, or mount the same JSON and set
`PORTAL_VALIDATOR_READ_ONLY_POLICY_FILE` (maximum 64 KiB). Configure only one:

```json
{
  "safe_application_requests": [
    {
      "method": "POST",
      "host": "portal.example.com",
      "path": "/api/read-query",
      "classification": "APPROVED_READ_POST"
    },
    {
      "method": "POST",
      "host": "portal.example.com",
      "path_pattern": "/api/items/{segment}/query",
      "classification": "APPROVED_READ_POST"
    }
  ],
  "access_gates": [
    {"host": "portal.example.com", "selector": "#approved-access-gate"}
  ]
}
```

Rules use exact hosts and exact or segment-bounded paths. Separately, and on by
default (`auto_allow_read_only_posts`), a POST the application issues by itself
(fetch/XHR from an in-scope page to a portal or approved resource host) is allowed
without a rule when it carries read-only evidence: a GraphQL body of queries
only, a JSON-RPC read method, or a path that names a read operation (search,
list, get, query...) and no write operation (save, update, delete, submit,
export, track, token...). Form submissions, uploads, mutations and anything
ambiguous stay blocked; response status never establishes safety. The
application's own session renewal (`auto_allow_session_renewal`, default on) is
allowed for refresh-token exchanges and session refresh/keepalive endpoints on
portal hosts, and for refresh-token exchanges to identity hosts that are
approved, took part in sign-in, or hold the session profile's cookies. See
[docs/RELEASE-1.13.8.md](docs/RELEASE-1.13.8.md). An access-gate selector must resolve to one visible,
explicitly approved control, and any non-safe request caused by it still needs
its own safe-request rule. Authentication POSTs retain their separate narrow
main-frame authentication-chain exception. Browser-native session refresh runs
inside the same context; lost authenticated sessions terminate remaining route
validation as `SESSION_EXPIRED` instead of creating misleading failures.

For one scan, open **Discovery & health → Advanced → Approved read-only API
operations** and add a POST hostname plus exact path (or a bounded `{segment}`
pattern). Only add operations confirmed read-only by their application owner.
These approvals are not stored in browser preferences and do not authorize
unrelated requests, private-network access, or new crawl origins. The API field
is `approved_read_post_operations`, for example:

```json
{
  "target": "https://portal.example.net",
  "approved_read_post_operations": [
    {"method": "POST", "host": "api.example.net", "path": "/v1/read-query"}
  ]
}
```

The portal must naturally generate the call; the validator never creates or
replays its body. Blocked calls remain visible in the inventory as
`BLOCKED_BY_POLICY`, with an explicit reason and no fabricated HTTP response.
`network_observation` reconciles the
scan-wide observed methods and request count with the serialized API inventory,
including calls made during discovery or outside a route snapshot. Request
correlation follows the live underlying Playwright request rather than a reused
Python object address.

The inventory includes approved, unverified, policy-blocked, failed, canceled,
and incomplete POST observations. Its seven `POST_*` classifications describe
independent evidence: observing a POST never establishes read-only approval, and
authentication bootstrap is not an approved business read. The eight POST
diagnostics distinguish calls from unique endpoints. Endpoint counters can
overlap when an endpoint has calls with different decisions. "Without completed
responses" includes blocked calls, failures, cancellations, and unfinished
responses; it does not assert that every such call reached the server.

`network_observation.total_http_requests_observed` counts all observed HTTP/S
requests, including documents and assets. The legacy `observed_requests` field
remains the API-only count, reconciled with inventory calls. Responses never
establish approval by themselves. Browser-context listeners cover fetch, XHR,
frames, SPA transitions, and authentication navigation before initial navigation.
Service workers remain blocked to prevent bypassing request interception;
worker-only behavior and requests the application never initiates are not
exercised or reported as healthy. No endpoint is probed or replayed to fill a gap.

Authentication modes are anonymous, HTTP Basic, bearer/token, custom headers,
cookies, and mounted Playwright `storage_state`. Reports use generic behavioral
classifications such as `PASS`, `AUTH_REQUIRED`, `AUTH_FAILED`, `AUTH_TIMEOUT`,
`MFA_REQUIRED`, `SESSION_EXPIRED`, `ACCESS_RESTRICTED`, `TLS_ERROR`,
`DNS_ERROR`, `NETWORK_ERROR`, `TIMEOUT`, `HTTP_ERROR`, and `NAVIGATION_ERROR`.
**No authentication** is the default for public portals. Public documentation
paths containing protocol words and optional peripheral sign-in widgets do not
by themselves establish an authentication boundary. Visible primary login/MFA
forms, HTTP 401 and actual authentication protocol evidence remain enforced.

Access restrictions (HTTP 403), rate limiting (HTTP 429), and visible access
challenges are separate from **Auth issues** in reports. They limit application
coverage and do not prove that credentials are required, that application
content was validated, or that the application itself failed. TLS verification
still reports the actual HTTPS handshake separately. The validator does not
bypass access challenges or retry them using alternate browser identities.

Endpoint coverage means requests naturally observed while visiting reachable
routes and safe UI views within configured limits, not every endpoint that may
exist on a server. Approved read-only POSTs are executed by the application and
health-checked from their actual responses; unapproved attempts remain visible
as blocked/not executed. Do not assume POST safety from its URL or a successful
HTTP status. Authenticated-only routes, unvisited controls, denied destinations,
worker-only requests, and calls the application never initiates remain outside
verified coverage. Supply an owner-approved session, necessary resource/API
hosts, and exact read-only POST approvals when needed; no endpoint guessing or
blind request replay is performed.

Bearer input accepts either a raw token or one leading `Bearer` scheme and is
normalized to exactly one `Authorization: Bearer ...` header. The transient
secret field is cleared after submission and secret values are never returned.
In SSO mode, the validator owns no Authorization header and does not replace an
application-generated bearer credential.

Treat `storage_state` files as secrets: generate them through an approved
authentication workflow, store them in an OpenShift Secret, mount them
read-only at `/auth`, restrict access, rotate them, and never commit them.
The UI discovers valid `*.json` profiles from this mount; users cannot enter an
arbitrary container path. Desktop browser sessions are separate from the
Playwright Chromium session running in OpenShift.

### Explicit authentication and readiness configuration

Approved authentication hosts are entered in the Authentication panel or supplied
by an administrator-managed policy file, separately from portal, resource/API and
credential hosts. Reports show the effective approved count
(`scan_configuration.authentication_host_count`) and its manual/operator source
counts (`submitted_authentication_host_count`, `operator_authentication_host_count`).
Source counts may overlap; effective approvals are deduplicated. An SSO profile
restores only scoped browser state; it never implicitly approves hosts, and
switching profiles preserves the manually entered host field.
Do not add guessed identity providers or move authentication POSTs into the
business read-only allowlist. Public websites need no profile by default.

The validated API field is `authentication_hosts` (not `authenticationHosts`).
Unknown scan/authentication fields are rejected, and validation errors contain
only safe field/code guidance, never submitted credentials. Missing or malformed
profiles are rejected before an asynchronous scan is accepted. For example:

```json
{
  "target": "https://portal.example.net",
  "authentication": {"mode": "storage_state", "storage_profile": "approved-session"},
  "authentication_hosts": ["login.example.net", "identity.example.org"],
  "readiness_selector": "[data-app-ready]",
  "readiness_event": "portal:ready"
}
```

Both readiness conditions are optional. Configure only conditions the target
actually provides; if both are set, both are required. The event observer is
installed before document scripts, stores a boolean without payloads, and resets
for each full-document navigation. Authentication diagnostics distinguish missing
host approval, an inactive transaction, and other policy failures. Blocked or
expired authentication cannot establish complete protected-application coverage.

An optional administrator-owned JSON policy can supply previously approved
destinations without re-entering them for each scan. Mount it read-only, separately
from `/auth` session files, and set `PORTAL_VALIDATOR_AUTH_POLICIES_FILE` to its
container path, for example `/etc/portal-validator/auth-policies/policies.json`:

```json
{
  "version": 1,
  "policies": [
    {
      "id": "approved-sso",
      "portal_hosts": ["portal.example"],
      "authentication_hosts": ["identity.example"],
      "authentication_endpoints": ["https://portal.example/custom/relay"]
    }
  ]
}
```

Policies match the exact target hostname, without wildcard, suffix or automatic
subdomain approval. Matching operator hosts are combined with manually submitted
hosts; the combined limit is 25. `authentication_endpoints` is optional and names
explicitly approved nonstandard authentication POST destinations by scheme,
host, port and path. Configured endpoints cannot contain queries, fragments,
credentials, wildcards or ambiguous paths, and their hosts must belong to that
policy's portal or authentication hosts. Endpoint approval still requires a
validated active flow, approved source/destination, protocol evidence and every
network/redirect check; it does not authorize arbitrary business POSTs.

Leaving the environment variable unset preserves manual configuration. A
configured invalid or unavailable file fails startup or rejects new scans rather
than silently removing policy. The service never derives approvals from cookies,
local storage or redirects, and exposes no profile-host metadata endpoint.
Reports expose policy counts, not policy contents or identifiers. Store operator
policies in a separately restricted ConfigMap or Secret; changing these optional
approvals requires operator configuration, not a session-state rewrite. Existing
CA and session Secret mounts need no change for this release.

Authentication bootstrap waits for a read-only application-readiness predicate,
with document-replacement events, cancellation and configured deadlines. A fixed
750 ms quiet period is not treated as readiness. Existing optional selectors and
events remain supported; without them, the rendered-shell checks apply. These
checks do not prove compatibility with every portal or identity provider.

### Automatic session refresh

For a profile named `/auth/approved.json`, an optional read-only companion file
`/auth/approved.refresh.json` enables silent browser refresh:

```json
{
  "refresh_url": "https://identity.example.net/session/refresh",
  "timeout_ms": 60000,
  "settle_ms": 1500
}
```

The mounted state seeds a private `0600` runtime copy. Before crawling, the same
Playwright context visits the configured refresh URL, allowing the identity
provider's normal refresh cookie/token flow to run. After a successful portal
validation, the updated browser state is atomically saved under
`$HOME/.portal-validator/sessions` and reused by later scans in that pod. The
refresh URL, cookies, tokens, and storage contents are never returned in a
report. An interactive login or MFA challenge is not guessed or bypassed; it is
reported as `SESSION_EXPIRED`, `AUTH_REQUIRED`, or `MFA_REQUIRED`. Pod-local
state is intentionally ephemeral, so the mounted Secret remains the bootstrap
source after a rollout.

Run this service only for systems you are authorized to validate. Enable
[secure mode](docs/auth.md) and restrict ingress. Administrators share access
to all mounted profiles. Use separate deployments for separate trust boundaries.

## Enterprise CA trust

The container entrypoint is the only trust writer. Before Uvicorn starts it:

1. Reads the required managed bundle from
   `PORTAL_VALIDATOR_MANAGED_CA_BUNDLE`.
2. Recursively discovers `*.crt`, `*.pem`, and `*.cer` under the existing
   `/etc/portal-validator/zscaler` mount by default. Colon-separated directory
   overrides and legacy file inputs remain supported for compatibility.
3. Parses every discovered X.509 certificate, rejects malformed/private-key
   inputs, skips non-CA certificates, and fails if no usable self-signed root
   is present.
4. De-duplicates certificates and atomically writes `RUNTIME_CA_BUNDLE` under
   the writable non-root home.
5. Initializes `CHROMIUM_NSS_DB` with an empty password when needed and imports
   only semantically validated self-signed enterprise roots with `C,,` trust.
   Intermediates remain available in the PEM bundle but never receive NSS root
   trust. The general managed bundle is never copied into NSS. Stable logical-
   path nicknames and fingerprint checks make restarts idempotent and safely
   handle ConfigMap certificate rotation without touching unrelated entries.
6. Exports `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE`, then
   uses `exec` to start the original command.

The OpenShift-managed ConfigMap remains read-only and is never overwritten.
Certificates are mounted at deployment time, not baked into the image. TLS
verification remains enabled (`ignore_https_errors=False`); no insecure bypass
flags are used.

Relevant environment variables:

| Variable | Default / purpose |
|---|---|
| `HOME` | `/tmp/portal-validator-home` |
| `PORTAL_VALIDATOR_MANAGED_CA_BUNDLE` | `/etc/portal-validator/certs/ca-bundle.crt` (required) |
| `PORTAL_VALIDATOR_ADDITIONAL_CA_DIRS` | Colon-separated required directories; defaults to `/etc/portal-validator/zscaler` |
| `PORTAL_VALIDATOR_BROWSER_CA_DIRS` | Optional browser-root override; defaults to the additional CA directories |
| `PORTAL_VALIDATOR_ADDITIONAL_CA_FILES` | Legacy OS-path-separated required PEM files |
| `PORTAL_VALIDATOR_OPTIONAL_CA_DIRS` | OS-path-separated optional certificate directories |
| `RUNTIME_CA_BUNDLE` | `$HOME/.portal-validator/ca-bundle.crt` |
| `CHROMIUM_NSS_DB` | `$HOME/.local/share/pki/nssdb` |
| `PORTAL_VALIDATOR_TRUST_STATUS` | `$HOME/.portal-validator/trust-status.json` |
| `LOG_LEVEL` | `INFO`; use `DEBUG` only for diagnostics |

## Images

The Linux AMD64 release uses Playwright for Python 1.65.1 and a single
Chromium 159.0.8154.112 payload. The production image runs as UID/GID 10001.
The build verifies browser launch and checks the runtime files against a
generated hash manifest. The signed build inputs came from the validated
working tree before the release commit. An unverified Git revision in
diagnostics reflects that build history.

Use the [digest-pinned distribution](docs/installation.md) for deployment.
The debug Dockerfile remains available for isolated development only.

## OpenShift

OpenShift rollout is outside the qualified release scope. This example uses a
preloaded AMD64 image and creates no external Route. Preload the referenced manifest on the intended node and provide the
`portal-validator-users` Secret with a `users.json` key as described in the
[access guide](docs/auth.md). A pre-existing Route or permissive network
policy must be reviewed separately. Applying this manifest will not remove it.

`openshift/deployment.yaml` creates an injection-labeled
`portal-validator-trusted-ca` ConfigMap for the managed bundle. It mounts that
bundle read-only and mounts every key from the existing combined
`portal-validator-zscaler-ca` ConfigMap at `/etc/portal-validator/zscaler`.
The cluster-managed ConfigMap is not modified and no additional CA ConfigMap is
created:

```bash
oc apply -f openshift/deployment.yaml
```

The deployment disables service-account token mounting, runs non-root, drops
all Linux capabilities, disallows privilege escalation, and uses the runtime
default seccomp profile. `$HOME` under `/tmp` is ephemeral by design, so every
new pod reconstructs trust from mounted ConfigMaps.

Verify a fresh pod:

```bash
oc logs deploy/portal-validator
oc exec deploy/portal-validator -- sh -c \
  'tr "\000" "\n" </proc/1/environ | grep -E "^(HOME|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|PORTAL_VALIDATOR_MANAGED_CA_BUNDLE|PORTAL_VALIDATOR_ADDITIONAL_CA_DIRS|PORTAL_VALIDATOR_BROWSER_CA_DIRS|RUNTIME_CA_BUNDLE|CHROMIUM_NSS_DB)="'
oc exec deploy/portal-validator -- sh -c \
  'grep -c "BEGIN CERTIFICATE" "$RUNTIME_CA_BUNDLE"'
oc exec deploy/portal-validator -- sh -c \
  'cat "$PORTAL_VALIDATOR_TRUST_STATUS"'
oc exec deploy/portal-validator -- sh -c 'certutil -L -d "sql:$CHROMIUM_NSS_DB"'
oc exec deploy/portal-validator -- curl --fail --show-error --location https://google.com
oc exec -i deploy/portal-validator -- python - <<'PY'
from pathlib import Path
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    path = Path(p.chromium.executable_path)
    print("Playwright Chromium:", path, "exists:", path.is_file())
    browser = p.chromium.launch(headless=True)
    for url in ("https://google.com", "https://your-authorized-internal-portal.example"):
        page = browser.new_page()
        response = page.goto(url, wait_until="domcontentloaded", timeout=60000)
        print(url, "STATUS:", response.status if response else None, "TITLE:", page.title())
        page.close()
    browser.close()
PY
```

## Development and reports

```bash
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pip install --upgrade playwright==1.66.1
python -m pip check
python -m playwright install chromium firefox webkit
python -m pytest -q
python -m uvicorn app.main:app --host 127.0.0.1 --port 8080 --no-proxy-headers --no-access-log
```

Open [the local dashboard](http://127.0.0.1:8080/). This development command
defaults to unauthenticated loopback access. See [secure mode](docs/auth.md)
for accounts, roles, network controls and audit logs.

For local multi-engine testing, complete the Playwright upgrade before installing browsers.
The older wheel in the container build inputs embeds Node 26.13.1. The production Dockerfile
replaces that binary with Node 26.15.1 and installs its own pinned Chromium build.
The desktop upgrade also replaces Firefox 159. Keep these installations separate.

The hardened production and debug images ship Chromium. A missing engine
reports `BROWSER_UNAVAILABLE` and leaves the other checks running. For local
multi-engine tests install the browsers above in an isolated development environment.
The [retired integration image](security/release-images.json) is excluded from
builds and deployments. Firefox and WebKit buffer intercepted
responses to inspect redirects. They refuse POST replays, unsolicited document
redirects and cross-origin subresource redirects. WebKit can hide cookies at
interception time. Use Chromium or Firefox when API calls need those cookies.

### Asynchronous scan API

Example request body for `POST /api/scans`

```json
{
  "target": "https://www.example.org/",
  "check_links": true,
  "include_sitemap": true,
  "start_urls": ["/help", "/catalog?page=2"],
  "max_pages": 500,
  "max_depth": 10,
  "total_timeout_ms": 1800000
}
```

`start_urls` accepts up to 10,000 entries. These pages and sitemap entries
start at depth one and follow the normal read-only page validation rules.
`include_sitemap` defaults to false. When enabled, discovery requests
`/sitemap.xml` without credentials or cookies and follows same-origin XML or
gzip XML index entries. Sitemap requests check DNS, destination policy and TLS,
and do not follow HTTP redirects. Limits are 32 sitemap documents, 4 MiB per
document before and after decompression, 50,000 unique page locations and the
landing page's discovery budget. `sitemap.urls_discovered` counts unique
locations before page and scope filtering. Unavailable or incomplete sitemap
discovery limits coverage while normal links are still checked. Use explicit
paths for pages listed only in protected or nonstandard sitemaps.

The UI does not keep a long-running request open through the OpenShift router.
It creates a scan with `POST /api/scans`, polls `GET /api/scans/{scan_id}`, and
retrieves the completed report from `GET /api/scans/{scan_id}/report`. Creation
returns `202 Accepted` immediately. `POST /api/scans/{scan_id}/cancel` requests
graceful cancellation; the current route finishes and the shared browser
context is closed before a partial report is finalized. The legacy synchronous
`POST /api/scan` remains available for compatible clients, but new integrations
should use the asynchronous endpoints.

States are `QUEUED`, `STARTING`, `AUTHENTICATING`, `DISCOVERING`, `VALIDATING`,
`FINALIZING`, `COMPLETED`, `PARTIAL`, `FAILED`, and `CANCELLED`. Progress and
errors contain only sanitized metadata. The configured total timeout is the
application scan budget and produces `PARTIAL / SCAN_TIMEOUT`; it is not an
HTTP request timeout.

The job registry is bounded and process-local. The supplied deployment uses a
single application replica. Multi-replica or restart-surviving job retrieval
requires a shared job store such as an approved database or Redis deployment.

Each result separates `page_load_status` (`LOADED`/`FAILED_TO_LOAD`) from
`validation_status` (`PASS`/`WARNING`/`FAIL`/`NOT_TESTED`) and the authoritative
page outcome (`PASS`, `PASS_WITH_WARNINGS`, authentication outcomes, or an
actual failure). `PASS_WITH_WARNINGS` remains a passed page. Expected resources
skipped by validator policy are informational and deduplicated; unexpected
failed subresources remain warnings and do not turn a successfully loaded main
document into a load failure. `tls_status=TRUSTED` means Chromium completed certificate-chain
validation; it does not claim independent inspection of the origin certificate
when an enterprise TLS proxy is present.

Report schema `2.6` keeps route identity independent from the rendered title and
adds route-level application API coverage plus network-settle evidence.
It preserves canonical hash/hashbang/history paths and exposes `route_name`,
`route_name_source`, `route_name_confidence`, `display_path`, `spa_route`, and
deduplicated discovery provenance. Navigation labels and accessible names rank
ahead of headings and document titles, so a shared SPA title cannot collapse
distinct routes. A failed validation also includes `failure_dimension`,
`failure_reason`, and sanitized supporting findings while retaining document
HTTP status as independent evidence. Client-only transitions display
`N/A (SPA)` rather than fabricating an HTTP response.

The default `query_parameter_policy` is `preserve`, so `/course?id=1` and
`/course?id=2` are checked separately. Use `ignore` to collapse ordinary
document queries or `allowlist` with `allowed_query_parameters` to keep selected
names. Known authentication and tracking parameters are excluded. SPA fragment
parameters remain distinct unless excluded by the allowlist. Same-document routes retain their source
document; if another queued destination replaces it, the source is restored
through the existing guarded navigation before activating the SPA route.

The portal-health summary reports discovered, eligible, queued, validated,
skipped, and not-tested routes. `coverage_grade` is `COMPLETE`, `PARTIAL`,
`LIMITED`, or `UNKNOWN`, separately from execution status and termination reason.
Coverage describes observed reachable scope, never proof of all application
routes or APIs. Unresolved navigation controls prevent complete observed
coverage. `route_inventory` includes both validated results and evidenced
unvisited routes with explicit limit/coverage reasons; `results` remains the
validation-only stream for compatibility. The default `max_pages` of 500
limits the number of visited routes. Discovery can identify additional routes.
Terminal counters follow `discovered = validated +
not_tested + skipped`; unexecuted routes carry an explicit reason. Summary cards
drill into route, API, resource, security, and coverage evidence.

Observed API calls are aggregated by sanitized method/host/normalized path with
status distribution, timing, failure classification, affected routes, allowed
and blocked counts, request classifications, and bootstrap/authentication/route
validation/session-refresh phase counts. Every natural method is observed
before read-only enforcement. Completed responses, headers-only/incomplete
observations, cancellations, policy blocks, HTTP errors and transport failures
are distinguished with structured reasons. Passive browser observation is
explicitly separate from active API testing, which is not performed.
Naturally observed authentication POSTs are
visible, but bodies, credentials, and sensitive headers are never captured.
Required route APIs and optional/background APIs
are attributed separately so an explained critical dependency failure can fail
a route without treating telemetry as equivalent. Resources,
APIs, and routes remain separate inventories. Browser APIs are observed only
from natural application activity; the validator never probes or replays a
discovered endpoint. Observed API Inventory is therefore not an active API
scanner. Document-level security recommendations are evaluated on
actual document responses and are not repeated for each inherited SPA route.

Same-document routes preferentially reactivate the originally discovered safe
semantic link/menu/tab control. Direct history/hash transitions are a fallback.
After activation, a bounded adaptive settle window combines DOM stability with
route-scoped network quiet so delayed component and microfrontend requests are
attributed before the route closes. Config traffic is reported separately from
application API coverage; blocked business requests remain visible without being
treated as target network failures.

Route **Time** and slow warnings now use `application_load_ms`, a passive
application-readiness estimate: navigation/SPA activation plus observed render
and network work, excluding trailing stability confirmation, minimum observation
waits, and discovery/reporting overhead. The report separately exposes
`application_navigation_ms`, `application_settle_ms`, `validator_overhead_ms`,
and `total_validation_ms`, with detailed DOM/API/observation timings retained.
`application_load_ms = application_navigation_ms + application_settle_ms`;
validator overhead is the remaining route validation time. This is not a Core
Web Vitals measurement. Slow warnings compare this estimate against the exact
UI-configured `slow_page_threshold_ms`, for example
`Slow route: 5.82s > configured 5.0s threshold`.
API **Average Time (ms)**/**Worst Time (ms)** use completed responses only;
blocked, pending, and failed requests cannot inflate response-time averages.
**Refresh Calls** counts recognized authentication/session-refresh traffic,
not ordinary repeated application calls. Bootstrap, authentication, and route
calls retain separate phase counts.

**Maximum time / route** (`timeout_ms`) bounds navigation, readiness, and route
discovery rather than forcing each route to wait that long. The total scan
budget starts at scan entry and includes browser queue/startup time; expiry
preserves completed routes and reports remaining coverage as partial/not tested.
Advanced settings independently configure DOM stability (`render_settle_ms`),
minimum observation (`min_observation_ms`), and network quiet (`network_quiet_ms`).
Observation listeners remain active throughout the browser context lifetime;
shortening readiness waits does not uninstall API listeners. Requests that
finish after a route closes are reconciled with their initiating route.
The report includes a secret-free `scan_configuration` snapshot and
`scan_timing` diagnostics for authentication, discovery, validation, finalization,
browser/page counts, and full versus SPA navigations.

Approved, naturally issued read-only POSTs are observed and evaluated even when
asset/resource checking is disabled. Approval still requires an explicit
method/host/path rule and does not bypass SSRF policy. A completed required API
500 is a target failure; a denied POST is a validator-policy block, not a target
failure. Popup-origin requests retain their initiating route and shared session.
No endpoint is probed, replayed, or given blanket POST permission.

API and route **Columns** controls independently persist only column visibility
in `portal-validator.api-columns` and `portal-validator.route-columns`. All new
columns default to visible, identifying columns remain available, and density
defaults to Compact. Header tooltips describe each metric. Every
`PASS_WITH_WARNINGS` route exposes `warning_count` and structured
`warning_reasons` with a code, description, affected component, safe evidence,
and threshold where applicable. The table shows warning counts and summaries;
route details show readable reasons without requiring raw JSON. Healthy still
includes both PASS and PASS_WITH_WARNINGS; warnings never count as failed routes.

The collapsible **Resource Details** view reads the browser's natural
ResourceTiming entries without additional downloads. Transfer size, encoded body
size, and decoded body size are separate byte measurements; inaccessible timing
data is unavailable, not a fabricated zero. Total transfer covers measurable
resources only. Large resources remain non-blocking warnings. Independent
Advanced thresholds default to 512 KiB for images and CSS/fonts, and 1 MiB for
JavaScript and other resources (`large_image_threshold_bytes`,
`large_css_font_threshold_bytes`, `large_js_threshold_bytes`, and
`large_resource_threshold_bytes`). Resource Details supports search, route,
status, type, failed/large filters, numeric sorting, and independent column
visibility; API method filtering explicitly distinguishes no observed POSTs
from POSTs hidden by filters.

Logs are structured JSON with a per-scan ID. URLs, query secrets, credentials,
tokens, cookies, storage state, and certificate/private-key material are
redacted or excluded at the centralized logging boundary.

## Troubleshooting classifications

- `TLS_ERROR`: Chromium rejected the certificate chain. Verify the managed and
  additional CA mounts, entrypoint logs, runtime bundle, and NSS database; do
  not add a TLS bypass.
- `AUTH_REQUIRED`: the page exposed a login/authentication flow and no usable
  authenticated session was supplied. Use an approved `storage_state` or other
  supported mode.
- `AUTH_FAILED` / `SESSION_EXPIRED`: supplied authentication was rejected or a
  saved browser session returned to login. Rotate or recreate the secret.
- `ACCESS_RESTRICTED`: the server returned HTTP 403, HTTP 429, or an equivalent
  restricted result. This does not establish a login requirement. Confirm
  owner-approved access and rate limits; application coverage is incomplete.
  A personal browser may succeed because it has a solved challenge, cookies,
  account state, browser reputation, or a different egress IP. Use an
  owner-approved mounted Playwright storage profile when the portal requires
  that session; the validator does not bypass access controls or replay a
  workstation browser session automatically.
- `CHALLENGE_REQUIRED`: an access challenge was observed. It is not bypassed,
  not counted as an authentication failure, and does not prove portal health.
- `DNS_ERROR`: a destination did not resolve. Check cluster DNS and the exact
  hostname.
- `NETWORK_ERROR`: connection or SSRF policy blocked the destination. Private
  networks require explicit approval; metadata, loopback, and link-local
  destinations always remain blocked.
- `TIMEOUT` / `AUTH_TIMEOUT`: increase per-page or total timeout only after
  checking DNS, proxy, browser, and IdP latency.
- `HTTP_ERROR`: navigation completed but the server returned an HTTP error.
- `NAVIGATION_ERROR`: inspect the sanitized redirect chain and browser error;
  common causes are malformed redirects, redirect loops, or redirect limits.

## Local release signing

Use [the release public key](https://raw.githubusercontent.com/krishnamanaiducloud/portal-validator/main/cosign.pub) to verify signatures from this signing identity.
The fingerprint is the uppercase SHA-256 of the DER SubjectPublicKeyInfo.
It is `58B25BCD190E2D6905DCCA4B012EAB6F4B8903FFEE044FB5266FBDC5296379D1`. A chart annotation alone cannot establish a signature.

After the product tests, scans and local installation checks, review both
OCI manifest digests against the build evidence. Use Python 3.10+, PyYAML,
OpenSSL, ORAS and Cosign 3 in a trusted local terminal. Set `COSIGN_KEY`
to the path of the encrypted private key outside Git. Use the same version
for the chart, appVersion and production image. Preserve existing tags.
The following step is mandatory for a release to succeed.

```sh
python3 scripts/sign_release.py "$VERSION" "$IMAGE_DIGEST" "$CHART_DIGEST" || exit 1
python3 scripts/sign_release.py --verify-only "$VERSION" "$IMAGE_DIGEST" "$CHART_DIGEST" || exit 1
```

Before uploading, use `--preflight` with the same arguments to check the version, key and signing inputs. Publish only unused tags. Confirm the anonymous installation after signing.

The first command prompts locally and publishes legacy Cosign signatures by
digest. Both commands check the tag bindings, public key, Helm layer and
verified signatures. Stop on any failure. Never overwrite a release to retry
signing. For older releases with independent version numbers, verify the
exact manifest references from the release record directly.

```sh
cosign verify --new-bundle-format=false --key cosign.pub "docker.io/mohankrishna999/portal-validator@$IMAGE_DIGEST"
cosign verify --new-bundle-format=false --key cosign.pub "registry-1.docker.io/mohankrishna999/portal-validator-helm@$CHART_DIGEST"
```

The chart records `NOASSERTION` because the project does not declare a distribution license. This field grants no additional rights.
