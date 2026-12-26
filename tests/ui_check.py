import asyncio
import json
import os
from pathlib import Path

from playwright.async_api import async_playwright


async def check_page_outcomes(page, saved_report):
    """Page filters use the exclusive verdict, including unvisited and restricted URLs."""
    inventory = []
    for outcome, classification, reason, status in [
        ("PASSED", "PASS", "PASS", 200),
        ("WARNING", "PASS", "RESOURCE_SKIPPED", 200),
        ("FAILED", "HTTP_ERROR", "HTTP_ERROR", 503),
        ("BLOCKED", "AUTHORIZATION_DENIED", "AUTHORIZATION_DENIED", 403),
        ("UNVERIFIED", "NOT_TESTED", "NOT_TESTED_MAX_ROUTES", None),
        ("OUT_OF_SCOPE", "EXTERNAL_DESTINATION_DISCOVERED", "VALIDATION_SKIPPED_OUT_OF_SCOPE", None),
    ]:
        url = f"https://portal.example.com/{outcome.lower()}?id=5"
        inventory.append({
            "url": url, "route_name": outcome, "route_id": url, "status": status,
            "page_outcome": outcome, "page_outcome_reason": reason, "classification": classification,
            "requested_url": url, "final_url": url if status else None,
        })
    report = {
        **saved_report, "route_inventory": inventory, "results": inventory[:4],
        "summary": {**saved_report["summary"], "page_outcomes": {row["page_outcome"]: 1 for row in inventory}},
        "sitemap": {"status": "PARTIAL", "urls_discovered": 10},
    }
    await page.evaluate("report => renderReport(report)", report)
    assert "10 URLs discovered" in await page.locator("#sitemap-status").inner_text()
    assert await page.locator('[data-page-outcome="ALL"] .chip').inner_text() == "6"
    await page.locator("#result-search").fill("503")
    assert await page.locator("#result-list .route-cell code").inner_text() == "/failed?id=5"
    for row in inventory:
        selector = page.locator(f'[data-page-outcome="{row["page_outcome"]}"]')
        await selector.click()
        assert await selector.get_attribute("aria-pressed") == "true"
        assert await page.locator("#result-list .route-name-cell strong").all_text_contents() == [row["route_name"]]
        if row["page_outcome"] == "UNVERIFIED":
            assert "Page limit reached" in await page.locator("#result-list").inner_text()
        if row["page_outcome"] == "WARNING":
            assert await page.locator("#result-list .warning-count").inner_text() == "1"
    await page.locator("#result-filter").select_option("failure")
    assert await page.locator("#result-list .http-status").inner_text() == "503"
    for category, status, outcome, guidance in [
        ("CHALLENGE_REQUIRED", 403, "BLOCKED", "browser challenge"),
        ("ACCESS_RESTRICTED", 429, "BLOCKED", "retry window"),
        ("PAGE_RENDER_ERROR", 200, "FAILED", "blank"),
        ("DNS_ERROR", None, "FAILED", "hostname"),
    ]:
        blocked = {
            **report, "scan_status": "FAILED", "authentication_status": "FAILED",
            "start_page": {"requested_url": "https://site.example/?token=private", "status": status,
                           "page_outcome": outcome, "page_outcome_reason": category},
            "authentication_error": {"category": category, "http_status": status},
        }
        await page.evaluate("report => renderReport(report)", blocked)
        assert await page.locator("#page-outcomes").is_hidden()
        assert await page.locator("#result-list .route-row").count() == 0
        start = await page.locator("#start-page-status").inner_text()
        assert outcome.title() in start and "site.example" in start and "private" not in start
        if status:
            assert f"HTTP {status}" in start
        else:
            assert "HTTP" not in start
        assert guidance in await page.locator("#authentication-failure-guidance").inner_text()
        assert "Authentication status" not in await page.locator("#authentication-failure-details").inner_text()
        assert "AUTHENTICATION STATUS" not in (await page.locator("#summary").inner_text()).upper()
        assert await page.locator('[data-coverage-dimension="authentication"] strong').inner_text() == "NOT_TESTED"
        assert await page.locator("#sitemap-status").count() == 0
        assert "Authentication failed" not in await page.locator("#coverage").inner_text()
    await page.evaluate("report => renderReport(report)", saved_report)
    assert await page.locator("#page-outcomes").is_hidden()
    assert await page.locator("#page-results").is_visible()


async def check_scan_isolation(page, saved_report):
    """Exercise real submission plus delayed transport races without target traffic."""
    created = asyncio.Event()
    release_create = asyncio.Event()
    failure = {
        **saved_report, "scan_id": "ui-auth-failed", "run_id": "ui-auth-failed",
        "scan_status": "FAILED", "authentication_status": "FAILED",
        "authentication_error": {
            "category": "AUTHENTICATION_BLOCKED", "stage": "AUTHENTICATING",
            "http_status": 403, "method": "POST",
            "endpoint": "https://identity.example.org/saml/acs",
            "policy_decision": "AUTHENTICATION_HOST_NOT_APPROVED", "duration_ms": 120,
        },
        "authentication_diagnostics": [{
            "reason": "AUTHENTICATION_HOST_NOT_APPROVED", "protocol": "SAML",
            "destination_host": "identity.example.org", "affects_authentication": True,
            "policy_reason": "THIRD_PARTY_RESOURCE_POLICY",
        }],
    }

    async def capture_failed_scan(route):
        created.set()
        await release_create.wait()
        await route.fulfill(status=202, json={"scan_id": "ui-auth-failed"})

    async def failed_status(route):
        await route.fulfill(status=200, json={
            "scan_id": "ui-auth-failed", "state": "FAILED", "report_ready": True,
            "validated": 0, "discovered": 0, "healthy": 0, "failed": 0,
        })

    async def failed_report(route):
        await route.fulfill(status=200, json=failure)

    await page.route("**/api/scans", capture_failed_scan)
    await page.route("**/api/scans/ui-auth-failed", failed_status)
    await page.route("**/api/scans/ui-auth-failed/report", failed_report)
    await page.evaluate("report => renderReport(report)", saved_report)
    assert await page.locator("#result-list .route-row").count() > 0
    assert await page.locator("#api-list .api-endpoint").count() > 0
    await page.locator("#scan-form").evaluate("element => element.dispatchEvent(new Event('submit', {bubbles:true,cancelable:true}))")
    await asyncio.wait_for(created.wait(), timeout=10)
    assert await page.locator("#results").is_hidden()
    assert await page.evaluate("lastReport === null")
    assert await page.locator("#result-list").inner_text() == ""
    assert await page.locator("#api-list").inner_text() == ""
    assert await page.locator("#raw-report").inner_text() == ""
    release_create.set()
    await page.wait_for_function("() => !scanSubmissionPending && document.getElementById('progress').hidden")
    assert await page.locator("#authentication-failure").is_visible()
    assert "AUTHENTICATION_BLOCKED" in await page.locator("#authentication-failure-details").inner_text()
    assert "operator-approved" in await page.locator("#authentication-failure-guidance").inner_text()
    assert await page.locator("#results").get_attribute("data-scan-id") == "ui-auth-failed"
    assert await page.locator("#result-list .route-row").count() == 0
    assert await page.locator("#api-list .api-endpoint").count() == 0
    assert await page.locator("#failed-endpoint-list [data-failed-endpoint]").count() == 0
    assert await page.evaluate("lastReport.summary.routes_discovered === 0 && lastReport.summary.routes_validated === 0 && lastReport.summary.routes_tested === 0 && lastReport.api_request_occurrences.length === 0")
    assert "NOT_STARTED" in await page.locator("#coverage").inner_text()
    assert "FAILED" in await page.locator("#summary").inner_text()
    assert "identity.example.org" in await page.locator("#authentication-diagnostic-list").inner_text()
    await page.unroute("**/api/scans", capture_failed_scan)
    await page.unroute("**/api/scans/ui-auth-failed", failed_status)
    await page.unroute("**/api/scans/ui-auth-failed/report", failed_report)
    # Promise-controlled responses test all race boundaries. A delayed request
    # from a superseded generation must not mutate newer UI or control state.
    races = await page.evaluate("""async () => {
      const originalFetch = window.fetch;
      const failureReport = lastReport;
      const json = value => new Response(JSON.stringify(value), {headers:{'content-type':'application/json'}});
      const outcomes = {};
      try {
        for (const phase of ['status','report']) {
          const generation = scanGeneration, scanId = `stale-${phase}`;
          activeScanId = scanId;
          let release, reached;
          const waiting = new Promise(resolve => { reached = resolve; });
          window.fetch = async url => {
            if (phase === 'report' && !String(url).endsWith('/report')) return json({scan_id:scanId,state:'COMPLETED'});
            return new Promise(resolve => { release = resolve; reached(); });
          };
          const pending = pollScan(scanId,generation).then(() => false,error => error instanceof StaleScanResponse);
          await Promise.race([waiting,new Promise((_,reject) => setTimeout(() => reject(new Error(`Stale ${phase} fixture was not reached`)),10000))]);
          ++scanGeneration;
          activeScanId = 'current-generation';
          release(json(phase === 'status' ? {scan_id:scanId,state:'COMPLETED'} : {...failureReport,scan_id:scanId,run_id:scanId}));
          outcomes[phase] = await pending;
          outcomes[`${phase}Render`] = renderReport({...failureReport,scan_id:scanId,run_id:scanId},{generation,scanId}) === false;
          stopProgress(generation);
          outcomes[`${phase}State`] = activeScanId === 'current-generation' && lastReport === failureReport;
        }
        const mismatchId = 'mismatched-report';
        activeScanId = mismatchId;
        window.fetch = async url => json(String(url).endsWith('/report') ? {...failureReport,scan_id:'another-scan',run_id:'another-scan'} : {scan_id:mismatchId,state:'COMPLETED'});
        outcomes.mismatchedReport = await pollScan(mismatchId,scanGeneration).then(() => false,error => error.message.includes('identity mismatch'));
        let releaseCancel, cancelReached;
        const cancelWaiting = new Promise(resolve => { cancelReached = resolve; });
        window.fetch = async () => new Promise(resolve => { releaseCancel = resolve; cancelReached(); });
        byId('cancel-button').disabled = false;
        byId('cancel-button').click();
        await Promise.race([cancelWaiting,new Promise((_,reject) => setTimeout(() => reject(new Error('Stale cancel fixture was not reached')),10000))]);
        ++scanGeneration;
        activeScanId = 'new-cancel-generation';
        byId('cancel-button').disabled = true;
        toast.textContent = 'Current scan message';
        releaseCancel(json({scan_id:mismatchId}));
        await new Promise(resolve => setTimeout(resolve,0));
        outcomes.cancel = toast.textContent === 'Current scan message' && byId('cancel-button').disabled;
        activeScanId = null;
        scanSubmissionPending = false;
        let releaseCreate, createReached;
        const createWaiting = new Promise(resolve => { createReached = resolve; });
        window.fetch = async (url,options) => {
          if (String(url) === '/api/scans' && options?.method === 'POST') return new Promise(resolve => { releaseCreate = resolve; createReached(); });
          return originalFetch(url,options);
        };
        form.dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}));
        await Promise.race([createWaiting,new Promise((_,reject) => setTimeout(() => reject(new Error('Stale create fixture was not reached')),10000))]);
        ++scanGeneration;
        activeScanId = 'new-create-generation';
        runButton.disabled = true;
        scanSubmissionPending = true;
        releaseCreate(json({scan_id:'stale-created-scan'}));
        await new Promise(resolve => setTimeout(resolve,0));
        outcomes.create = activeScanId === 'new-create-generation' && scanSubmissionPending && runButton.disabled && lastReport === null;
      } finally {
        window.fetch = originalFetch;
        stopProgress(scanGeneration);
        scanSubmissionPending = false;
        runButton.disabled = buildIdentityMismatch;
        runButton.querySelector('span').textContent = 'Run validation';
        renderReport(failureReport);
      }
      return outcomes;
    }""")
    assert races and all(races.values()), races
    await page.evaluate("""report => {
      const denied = {...report.results[0],route_id:'forbidden',url:'https://portal.example.com/restricted',
        route_name:'Restricted view',classification:'AUTHORIZATION_DENIED',page_load_status:'LOADED',status:403};
      renderReport({...report,results:[denied,...report.results],route_inventory:[denied,...report.results]});
      byId('result-filter').value = 'failure';
      renderRows();
    }""", saved_report)
    # A denied view is evidence of restricted access, never a broken application.
    assert await page.locator("#result-list .route-row").count() == 0
    await page.locator('[data-summary-action="access"]').click()
    assert await page.locator("#result-list .route-row").count() == 1
    assert "AUTHORIZATION_DENIED" in await page.locator("#result-list").inner_text()
    assert "403" in await page.locator("#result-list").inner_text()
    assert await page.locator("#authentication-failure").is_hidden()
    await page.evaluate("report => renderReport(report)", saved_report)
    assert await page.locator("#authentication-failure").is_hidden()
    assert await page.locator("#result-list .route-row").count() > 0


async def main():
    base_url = os.getenv("PORTAL_VALIDATOR_URL", "http://host.docker.internal:18080")
    screenshot = os.getenv("UI_SCREENSHOT", "/reports/portal-validator.png")
    console_errors = []
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            headless=True,
            args=["--disable-dev-shm-usage"],
        )
        page = await browser.new_page(
            viewport={"width": 1440, "height": 1100},
            device_scale_factor=1,
        )
        page.on(
            "console",
            lambda message: console_errors.append(message.text)
            if message.type == "error" else None,
        )
        profile_host_requests = []
        page.on("request", lambda request: profile_host_requests.append(request.url)
                if "/api/auth-profiles/" in request.url else None)

        async def profile_list_fixture(route):
            await route.fulfill(status=200, content_type="application/json", body=json.dumps({
                "profiles": ["fixture-one", "fixture-two"], "refresh_enabled_profiles": [],
                "message": "Synthetic mounted session profiles.",
            }))

        await page.route("**/api/auth-profiles", profile_list_fixture)
        await page.goto(base_url, wait_until="networkidle")
        build_metadata = await page.evaluate("async () => (await fetch('/api/diagnostics/build', {cache:'no-store'})).json()")
        assert build_metadata["version"] == await page.evaluate("FRONTEND_VERSION")
        assert await page.evaluate("loadedFrontendSha256") == build_metadata["frontend_sha256"]
        assert await page.evaluate("loadedFrontendIntegrity.startsWith('sha256-')")
        assert "Frontend matched" in await page.locator("#build-summary").text_content()
        assert await page.locator("#build-mismatch").is_hidden()
        await page.locator("#build-identity details > summary").click()
        assert build_metadata["frontend_sha256"] in await page.locator("#build-details").text_content()
        await page.evaluate("metadata => showBuildIdentity({...metadata, git_commit:null, build_timestamp:null, image_digest:null, source_integrity:{status:'UNVERIFIED',reason:'Local source metadata is unavailable.'}})", build_metadata)
        assert "commit unknown" in await page.locator("#build-summary").text_content()
        assert "Unknown" in await page.locator("#build-details").text_content()
        assert await page.locator("#build-identity").get_attribute("data-status") == "UNVERIFIED"
        await page.locator("#build-identity details > summary").click()
        build_fixture = dict(build_metadata)

        async def build_identity_fixture(route):
            await route.fulfill(status=200, content_type="application/json", body=json.dumps(build_fixture))

        await page.route("**/api/diagnostics/build", build_identity_fixture)
        scan_attempts = []
        page.on("request", lambda request: scan_attempts.append(request.url) if request.method == "POST" and request.url.endswith("/api/scans") else None)
        await page.locator("#target").fill("portal.example.com")
        for mismatch in ({"version": "0.0.0"}, {"frontend_sha256": "0" * 64}, {"source_integrity": {"status": "MISMATCH", "reason": "Synthetic source mismatch."}}):
            build_fixture.clear()
            build_fixture.update(build_metadata)
            build_fixture.update(mismatch)
            assert await page.evaluate("verifyBuildIdentity()") is False
            assert await page.locator("#run-button").is_disabled()
            assert await page.locator("#build-mismatch").is_visible()
            await page.locator("#scan-form").evaluate("element => element.dispatchEvent(new Event('submit', {bubbles:true,cancelable:true}))")
            await page.wait_for_function("() => buildIdentityCheck === null && !scanSubmissionPending")
            assert scan_attempts == []
            build_fixture.clear()
            build_fixture.update(build_metadata)
            assert await page.evaluate("verifyBuildIdentity()") is True
            assert await page.locator("#run-button").is_enabled()
        await page.unroute("**/api/diagnostics/build", build_identity_fixture)
        await page.evaluate("verifyBuildIdentity()")
        await page.locator("#target").fill("")
        assert await page.title() == "Portal Validator"
        assert await page.get_by_role(
            "heading", name="Know your portal. Route by route.",
        ).is_visible()
        assert await page.get_by_role("button", name="Run validation →").is_enabled()
        assert await page.locator("#auth-mode option").count() == 6
        assert await page.locator("#redirects").input_value() == "10"
        # Bounds/defaults are loaded from /api/scan-settings, not markup.
        await page.wait_for_function("document.querySelector('#timeout').max === '2147483647'")
        assert await page.locator("#pages").input_value() == "500"
        assert await page.locator("#pages").get_attribute("max") is None
        assert await page.locator("#query-policy").input_value() == "preserve"
        assert await page.locator("#start-urls").input_value() == ""
        assert not await page.locator("#include-sitemap").is_checked()
        await page.locator("#links").uncheck()
        assert await page.locator("#start-urls").is_disabled()
        assert await page.locator("#include-sitemap").is_disabled()
        await page.locator("#links").check()
        assert "Maximum time / route" in await page.locator("#timeout").evaluate("element => element.closest('label').textContent")
        assert await page.locator("#min-observation").input_value() == "300"
        assert await page.locator("#network-quiet").input_value() == "300"
        assert await page.locator("#slow-threshold").input_value() == "5000"
        assert await page.locator("#render-settle").input_value() == "400"
        assert await page.locator("#network-settle-cap").input_value() == "2000"
        assert await page.locator("#shell-marker-grace").input_value() == "2000"
        assert await page.locator("#ui-activation-timeout").input_value() == "5000"
        assert await page.locator("#auto-read-posts").is_checked()
        assert await page.locator("#auto-session-renewal").is_checked()
        assert await page.locator("#menu-settle").input_value() == "250"
        assert not await page.locator("#reexplore-navigation").is_checked()
        assert await page.locator("#navigation-actions").input_value() == "200"
        assert await page.locator("#navigation-actions").get_attribute("max") is None
        assert await page.locator("#depth").get_attribute("max") is None
        assert await page.locator("#total-timeout").get_attribute("max") == "2147483647"
        assert await page.evaluate("phaseConfiguration()") == {}
        await page.locator("#scan-timing-settings > summary").click()
        concurrency = page.locator("#concurrency-limit")
        await page.wait_for_function("document.querySelector('#concurrency-limit').max !== ''")
        concurrency_cap = int(await concurrency.get_attribute("max"))
        assert concurrency_cap >= 1
        assert await concurrency.input_value() == ""
        await concurrency.fill("1")
        assert await page.evaluate("phaseConfiguration()") == {"concurrency_limit": 1}
        await concurrency.fill(str(concurrency_cap + 1))
        assert f"at least 1 and at most {concurrency_cap}" in await page.evaluate("""() => {
          try { phaseConfiguration(); return ''; } catch (error) { return error.message; }
        }""")
        await concurrency.fill("")
        assert "concurrency_limit" not in await page.evaluate("phaseConfiguration()")
        for control in ("navigation-timeout", "authentication-timeout", "api-timeout", "readiness-timeout", "per-route-timeout", "discovery-timeout"):
            await page.locator(f"#{control}").fill("12345")
        await page.locator("#readiness-selector").fill("[data-app-ready]")
        await page.locator("#readiness-event").fill("portal:ready")
        await page.locator("#authentication-hosts").fill("login.example.net, identity.example.org")
        assert await page.evaluate("phaseConfiguration()") == {
            "navigation_timeout_ms": 12345, "authentication_timeout_ms": 12345,
            "api_timeout_ms": 12345, "readiness_timeout_ms": 12345,
            "per_route_timeout_ms": 12345, "discovery_timeout_ms": 12345,
            "readiness_selector": "[data-app-ready]",
            "readiness_event": "portal:ready",
            "authentication_hosts": ["login.example.net", "identity.example.org"],
        }
        await page.locator("#api-timeout").fill("1")
        assert "must be an integer of at least" in await page.evaluate("""() => {
          try { phaseConfiguration(); return ''; } catch (error) { return error.message; }
        }""")
        for control in ("navigation-timeout", "authentication-timeout", "api-timeout", "readiness-timeout", "per-route-timeout", "discovery-timeout", "readiness-selector", "readiness-event", "authentication-hosts"):
            await page.locator(f"#{control}").fill("")
        await page.locator("#scan-timing-settings > summary").click()
        await page.locator("#auth-mode").select_option("storage_state")
        assert await page.get_by_text("Mounted SSO profile", exact=True).is_visible()
        assert "No authentication hosts entered manually" in await page.locator("#authentication-configuration-note").inner_text()
        assert "operator-approved policy" in await page.locator("#authentication-configuration-note").inner_text()
        assert "Choose a valid mounted SSO profile" in await page.evaluate("""() => {
          try { authenticationPayload(); return ''; } catch (error) { return error.message; }
        }""")
        entered_hosts = "LOGIN.EXAMPLE.NET., identity.example.org"
        await page.locator("#authentication-hosts").fill(entered_hosts)
        for profile in ("fixture-one", "fixture-two"):
            await page.locator("#auth-profile").select_option(profile)
            assert await page.locator("#authentication-hosts").input_value() == entered_hosts
            assert await page.evaluate("authenticationPayload()") == {"mode": "storage_state", "storage_profile": profile}
            assert await page.evaluate("phaseConfiguration().authentication_hosts") == ["login.example.net", "identity.example.org"]
        await page.wait_for_load_state("networkidle")
        assert profile_host_requests == []
        await page.locator("#authentication-hosts").fill("")
        await page.locator("#auth-profile").select_option("")
        await page.locator("#read-post-settings > summary").click()
        await page.locator("#add-read-post").click()
        await page.locator("#add-read-post").click()
        operations = page.locator(".read-post-operation")
        assert await operations.count() == 2
        await operations.nth(0).locator(".operation-host").fill("api.example.net")
        await operations.nth(0).locator(".operation-path").fill("/v1/query")
        await operations.nth(1).locator(".operation-host").fill("API.EXAMPLE.NET.")
        await operations.nth(1).locator(".operation-path-type").select_option("path_pattern")
        await operations.nth(1).locator(".operation-path").fill("/v1/items/{segment}/query")
        assert await page.evaluate("approvedReadPostOperations()") == [
            {"method": "POST", "host": "api.example.net", "path": "/v1/query"},
            {"method": "POST", "host": "api.example.net", "path_pattern": "/v1/items/{segment}/query"},
        ]
        await operations.nth(0).locator(".operation-graphql").check()
        assert (await page.evaluate("approvedReadPostOperations()"))[0]["graphql_queries_only"] is True
        await operations.nth(0).locator(".operation-graphql").uncheck()
        await operations.nth(1).locator(".operation-path").fill("/**")
        rejection = await page.evaluate("""() => {
            try { approvedReadPostOperations(); return null; }
            catch (error) { return error.message; }
        }""")
        assert "wildcards" in rejection
        await operations.nth(1).locator(".remove-operation").click()
        await operations.nth(0).locator(".remove-operation").click()
        await page.locator("#read-post-settings > summary").click()
        await page.evaluate("""
          renderReport({
            target:'https://portal.example.com', pages:1, run_id:'ui-check',
            summary:{routes_discovered:3,routes_validated:1,healthy_routes:1,routes_with_warnings:1,
              failed_pages:0,auth_issues:0,api_failures:0,resource_failures:0,slow_pages:0,
              read_only_blocks:5,duration_ms:125,total_scan_duration_ms:8500,routes_not_tested:2,console_failures:0,
              post_summary:{observed_calls:11,approved_read_only_calls:9,executed_approved_calls:8},
              post_diagnostics:{total_http_requests_observed:24,post_requests_observed:11,post_requests_allowed:9,
                post_requests_blocked:2,approved_read_only_post_endpoints:1,unverified_post_endpoints:2,
                post_requests_without_completed_responses:3,unique_post_endpoints_reported:2},
              unique_apis:6,business_apis:1,security_recommendations:1,
              api_requests_observed:15,api_requests_allowed:10,api_requests_sent:10,api_requests_responded:10,api_responses_completed:10,api_http_failures:1,api_requests_failed:1,
              api_requests_blocked:5,api_requests_canceled:0,api_requests_incomplete:0,api_requests_not_actively_tested:15},
            coverage:{scan_completeness:'PARTIAL',termination_reason:'MAX_ROUTES_REACHED',routes_discovered:3,routes_validated:1,routes_not_tested:2,routes_remaining:2,
              navigation_controls_discovered:5,navigation_controls_activated:3,navigation_controls_unresolved:2,coverage_reasons:[{code:'NAVIGATION_CONTROLS_UNRESOLVED',count:2}]},
            coverage_dimensions:{execution:{status:'COMPLETE',reason:'All admitted work finished.'},navigation:{status:'PARTIAL',reason:'Two controls could not be inspected.'},authentication:{status:'READY',reason:'The authorized application shell was rendered.'},api:{status:'PARTIAL',reason:'One observed request was blocked by policy.'}},
            navigation_coverage:{menus_expanded:2,successful_views:1},
            api_inventory:[{method:'GET',host:'api.example.net',endpoint:'/health',calls:1,status_2xx:1,
              status_3xx:0,status_4xx:0,status_5xx:0,network_failures:0,route_count:1,
              allowed_calls:1,blocked_count:0,application_bootstrap_phase_count:1,authentication_phase_count:0,route_validation_phase_count:0,session_refresh_phase_count:0,
              average_duration_ms:12,worst_duration_ms:12,health:'HEALTHY',observation_outcome:'HEALTHY',observation_status:'COMPLETED',routes_using_endpoint:['/health'],
              traffic_role:'MICROFRONTEND_CONFIG',completed_calls:1,response_status_counts:{200:1},validation_outcome:'PASSED',actively_tested:false,
              active_validation_status:'NOT_ACTIVELY_TESTED',validation_reason:'Completed during passive browser observation.'},
              {method:'POST',host:'api.example.net',endpoint:'/query',calls:10,status_2xx:8,
              status_3xx:0,status_4xx:1,status_5xx:0,network_failures:0,route_count:1,
              allowed_calls:9,blocked_count:1,application_bootstrap_phase_count:2,authentication_phase_count:0,route_validation_phase_count:8,session_refresh_phase_count:0,
              average_duration_ms:25,worst_duration_ms:40,health:'DEGRADED',observation_outcome:'WARNING',policies:['APPROVED_READ_POST'],policy_classifications:['APPROVED_READ_ONLY'],classification_counts:{APPROVED_READ_POST:9,BLOCKED_MUTATION:1},routes_using_endpoint:['/health'],
              response_status_counts:{200:8,401:1},failure_count:1,authentication_classifications:['NOT_AUTHENTICATION'],
              post_classifications:['POST_OBSERVED','POST_READ_ONLY_APPROVED','POST_READ_ONLY_UNVERIFIED','POST_BLOCKED_BY_POLICY','POST_MUTATION_RESTRICTED'],
              traffic_role:'APPLICATION_API',validation_outcome:'PARTIAL',actively_tested:false,
              active_validation_status:'NOT_ACTIVELY_TESTED',validation_reason:'Some calls completed; one call was blocked by read-only policy.'},
              ...['POST','PUT','PATCH','DELETE'].map((method, index) => ({method,host:'api.example.net',endpoint:`/blocked/${index}`,calls:1,status_2xx:0,
              status_3xx:0,status_4xx:0,status_5xx:0,network_failures:0,route_count:1,allowed_calls:0,
              blocked_count:1,application_bootstrap_phase_count:0,authentication_phase_count:0,route_validation_phase_count:1,session_refresh_phase_count:0,
              average_duration_ms:null,worst_duration_ms:null,health:'NOT_EXECUTED',observation_outcome:'BLOCKED_BY_VALIDATOR',observation_status:'BLOCKED_BY_POLICY',policies:['READ_ONLY_BLOCK'],routes_using_endpoint:['/health'],
              response_status_counts:{},failure_count:0,authentication_classifications:['NOT_AUTHENTICATION'],
              validation_outcome:'BLOCKED',actively_tested:false,active_validation_status:'NOT_ACTIVELY_TESTED',validation_reason:'Blocked by read-only policy; target response not tested.',
              post_classifications:method === 'POST' ? ['POST_OBSERVED','POST_READ_ONLY_UNVERIFIED','POST_BLOCKED_BY_POLICY','POST_MUTATION_RESTRICTED'] : []}))],
            resource_details:[
              {type:'IMAGE',host:'cdn.example.net',path:'/hero.png',route:'/health',status:200,duration_ms:34,transfer_size_bytes:700000,encoded_body_size_bytes:699000,decoded_body_size_bytes:699000,size_categories:['LARGE_IMAGE'],failed:false},
              {type:'IMAGE',host:'cdn.example.net',path:'/opaque.png',route:'/health',status:200,duration_ms:14,transfer_size_bytes:null,encoded_body_size_bytes:null,decoded_body_size_bytes:null,size_categories:[],failed:false},
              {type:'SCRIPT',host:'cdn.example.net',path:'/app.js',route:'/health',status:503,duration_ms:8,transfer_size_bytes:300,encoded_body_size_bytes:200,decoded_body_size_bytes:200,size_categories:[],failed:true}],
            resource_summary:{scope:'scan-wide unique resource calls',scan_wide_unique_resources:3,scan_wide_calls:3,route_scoped_calls:4,resources_observed:3,total_transfer_size_bytes:700300,resources_with_transfer_size:2,large_resources:1,large_images:1,resource_failures:1},
            security_recommendations:[{type:'MISSING_SECURITY_HEADER',header:'content-security-policy',
              severity:'RECOMMENDATION',impact:'NON_BLOCKING',affected_document_count:1,
              affected_documents:['https://portal.example.com/health']}],
            scan_configuration:{timeout_ms:15000,slow_page_threshold_ms:5000,min_observation_ms:500,network_quiet_ms:300},
            scan_timing:{authentication_ms:20,discovery_ms:30,route_validation_ms:125,total_scan_ms:175},
            results:[{url:'https://portal.example.com/health',requested_url:'https://portal.example.com/health',
              discovered_url:'https://portal.example.com/health',final_url:'https://portal.example.com/health',
              route_id:'/health',route_label:'Health',navigation_label:'Health',route_name:'Health',route_name_source:'NAVIGATION_LABEL',
              route_name_confidence:'HIGH',route_source:'navigation',display_path:'/health',host:'portal.example.com',
              canonical_route:'https://portal.example.com/health',discovery_sources:[{source:'semantic_navigation'}],duplicate_discovery_count:0,
              parent_route_id:'portal-root',parent_route_name:'Operations',navigation_hierarchy:['Operations','Health'],
              classification:'PASS_WITH_WARNINGS',page_load_status:'LOADED',validation_status:'WARNING',tls_status:'TRUSTED',
              security_headers_status:'PASS',navigation_status:'SUCCESS',render_status:'PASS',api_status:'PASS',
              resource_status:'PASS',console_status:'PASS',authentication_status:'PASS',read_only_status:'ENFORCED',
              navigation_type:'DOCUMENT_NAVIGATION',warning_findings:1,status:200,load_ms:125,navigation_ms:20,render_ready_ms:105,application_settle_ms:105,validator_observation_ms:6000,total_validation_ms:6125,application_load_ms:125,depth:1,slow:false,api_failures:0,
              resource_failure_count:0,read_only_blocks:0,console_errors:[],finding_details:[{type:'CONSOLE_WARNING',severity:'WARNING',message:'Optional component emitted a warning.'}],redirects:[],
              warning_reasons:[{code:'CONSOLE_WARNING',description:'Optional component emitted a warning.',severity:'WARNING',affected_component:'CONSOLE',evidence:{count:1},threshold:null}],
              render_health:{text_length:120},api_requests:[],failed_resources:[],frames:[],security_headers:{},
              external_links:[]}]
          })
        """)
        assert await page.locator("#result-list tr").count() == 1
        assert await page.locator("#result-list .route-name-cell strong").text_content() == "Health"
        assert await page.locator("#result-list .route-cell code").text_content() == "/health"
        assert "Operations › Health" in await page.locator("#result-list .route-hierarchy-cell").text_content()
        assert "semantic_navigation" in await page.locator("#result-list .route-discovery-cell").text_content()
        assert "2 unresolved" in await page.locator("#coverage").text_content()
        assert "NAVIGATION_CONTROLS_UNRESOLVED" in await page.locator("#coverage").text_content()
        assert "total application coverage remains unknown" in await page.locator("#coverage").text_content()
        assert await page.locator('[data-navigation-metric="visited_views"]').text_content() == "1"
        assert await page.locator('[data-navigation-metric="unresolved_controls"]').text_content() == "2"
        assert await page.locator('[data-navigation-metric="menus_expanded"]').text_content() == "2"
        assert await page.locator('[data-navigation-metric="successful_views"]').text_content() == "1"
        assert await page.locator('[data-coverage-dimension="execution"] strong').text_content() == "COMPLETE"
        assert await page.locator('[data-coverage-dimension="navigation"] strong').text_content() == "PARTIAL"
        assert await page.locator('[data-coverage-dimension="authentication"] strong').text_content() == "READY"
        assert "blocked by policy" in await page.locator('[data-coverage-dimension="api"] p').text_content()
        assert await page.locator("#api-lifecycle-api_http_failures").text_content() == "1"
        assert await page.locator("#failed-endpoint-list tr").count() == 1
        assert "/query" in await page.locator("#failed-endpoint-list").text_content()
        assert "/blocked/" not in await page.locator("#failed-endpoint-list").text_content()
        # Blocked requests must remain visible without inflating target failure counts.
        assert await page.locator("#request-issue-list tr").count() == 5
        assert "/blocked/0" in await page.locator("#request-issue-list").inner_text()
        assert "POLICY_BLOCKED" in await page.locator("#request-issue-list").inner_text()
        await page.evaluate("""() => {
          window.authDiagnosticOriginalReport = lastReport;
          renderReport({...lastReport, scan_configuration:{authentication_host_count:0},
            authentication_diagnostics:[{reason:'AUTHENTICATION_HOSTS_REQUIRED',protocol:'OAUTH_TOKEN',
              destination_host:'identity.example',source_host:'portal.example',source_approved:true,
              destination_approved:false,flow_active:false,affects_authentication:true,
              policy_reason:'THIRD_PARTY_RESOURCE_POLICY',body:'do-not-export-auth-secret',
              authorization:'do-not-export-auth-secret',source_url:'https://portal.example/?code=do-not-export-auth-secret'}]});
        }""")
        auth_diagnostic_text = await page.locator("#authentication-diagnostics").inner_text()
        assert "AUTHENTICATION_HOSTS_REQUIRED" in auth_diagnostic_text
        assert "0 approved authentication hosts" in auth_diagnostic_text
        assert "Approval source counts were not recorded" in auth_diagnostic_text
        assert "profile does not approve" in auth_diagnostic_text
        assert "do-not-export-auth-secret" not in auth_diagnostic_text
        await page.locator("[data-authentication-diagnostic]").first.click()
        auth_evidence = await page.locator("#evidence-content").inner_text()
        assert "THIRD_PARTY_RESOURCE_POLICY" in auth_evidence
        assert "do-not-export-auth-secret" not in auth_evidence
        assert "source_url" not in auth_evidence and '"body"' not in auth_evidence
        await page.locator("#evidence-close").click()
        await page.evaluate("""() => renderReport({...window.authDiagnosticOriginalReport,
          scan_configuration:{authentication_host_count:3, submitted_authentication_host_count:2,
            operator_authentication_host_count:2}, authentication_diagnostics:[]})""")
        assert await page.locator("#authentication-diagnostics").is_visible()
        approval_counts = await page.locator("#authentication-diagnostic-count").inner_text()
        assert "3 approved authentication hosts" in approval_counts
        assert "Submitted manually: 2; operator configuration: 2" in approval_counts
        assert "Source counts may overlap" in approval_counts
        assert "login.example.net" not in approval_counts and "fixture-one" not in approval_counts
        await page.evaluate("""() => renderReport({...window.authDiagnosticOriginalReport,
          scan_configuration:{authentication_host_count:0, submitted_authentication_host_count:0,
            operator_authentication_host_count:0}, authentication_diagnostics:[]})""")
        zero_approval_counts = await page.locator("#authentication-diagnostic-count").inner_text()
        assert "0 approved authentication hosts" in zero_approval_counts
        assert "Submitted manually: 0; operator configuration: 0" in zero_approval_counts
        assert await page.evaluate("authenticationHostApprovalSummary({authentication_host_count:'private-value'})") is None
        assert await page.evaluate("authenticationHostApprovalSummary(null)") is None
        await page.evaluate("renderReport(window.authDiagnosticOriginalReport); delete window.authDiagnosticOriginalReport")
        assert await page.locator("#authentication-diagnostics").is_hidden()
        await page.evaluate("""() => {
          window.failureInventoryOriginal = {apis:lastReport.api_inventory, resources:lastReport.resource_inventory};
          lastReport.api_inventory = [...lastReport.api_inventory,
            {method:'GET',host:'api.example.net',endpoint:'/remote<configuration>.json',status_5xx:1,
              response_status_counts:{502:1},failure_count:1,network_failures:0,response_body_failures:0,
              observation_outcome:'FAILED',lifecycle_status_counts:{INCOMPLETE:1},
              routes_using_endpoint:['/health'],first_seen:'2026-10-12T14:00:00Z',last_seen:'2026-10-12T14:00:01Z',
              validation_status:'FAILED',validation_reasons:[{code:'HTTP_502',message:'The endpoint returned HTTP 502.'}],
              ignored_private_payload:'synthetic-private-value'},
            {method:'POST',host:'api.example.net',endpoint:'/unfinished',response_status_counts:{},incomplete_calls:1,
              network_failures:0,status_4xx:0,status_5xx:0,response_body_failures:0},
            {method:'GET',host:'api.example.net',endpoint:'/transport',response_status_counts:{},network_failures:1,
              failure_count:1,routes_using_endpoint:['/health']}];
          lastReport.resource_inventory = [
            {host:'assets.example.net',path:'/remote.js',type:'SCRIPT',calls:1,failures:1,
              response_status_counts:{503:1},failure_type_counts:{HTTP_5XX:1},routes_using_resource:['/health']},
            {host:'assets.example.net',path:'/interrupted.js',type:'SCRIPT',method:'GET',calls:1,failures:1,
              response_status_counts:{200:1},failure_type_counts:{RESPONSE_BODY_FAILURE:1},routes_using_resource:['/health']},
            {host:'assets.example.net',path:'/policy-blocked.js',type:'SCRIPT',calls:1,failures:0,
              validator_blocks:1,response_status_counts:{},failure_type_counts:{POLICY_BLOCKED:1}},
            {host:'assets.example.net',path:'/pending.js',type:'SCRIPT',calls:1,failures:0,
              response_status_counts:{},failure_type_counts:{INCOMPLETE:1}}];
          renderFailedEndpoints();
        }""")
        assert await page.locator("#failed-endpoint-list tr").count() == 5
        issue_text = await page.locator("#request-issue-list").inner_text()
        for unresolved in ("/blocked/0", "/unfinished", "/policy-blocked.js", "/pending.js"):
            assert unresolved in issue_text
        assert "synthetic-private-value" not in issue_text
        assert "POLICY_BLOCKED" in issue_text and "INCOMPLETE" in issue_text
        await page.locator("#request-issue-list [data-request-issue]").first.click()
        issue_evidence = await page.locator("#evidence-content").inner_text()
        assert "synthetic-private-value" not in issue_evidence
        await page.locator("#evidence-close").click()
        failed_text = await page.locator("#failed-endpoint-list").text_content()
        for evidence in ("502 (1)", "503 (1)", "HTTP_FAILURE", "NETWORK_FAILURE", "Health",
                         "2026-10-12T14:00:00Z", "2026-10-12T14:00:01Z", "Not recorded"):
            assert evidence in failed_text, evidence
        for excluded in ("/blocked/", "/unfinished", "/policy-blocked.js", "/pending.js", "synthetic-private-value"):
            assert excluded not in failed_text, excluded
        assert await page.locator("#failed-endpoint-list configuration").count() == 0
        # Every rendered data column of every table is sortable; only the
        # failure tables' "Diagnostics" action column has no data to sort.
        unsortable = await page.evaluate("""() => [...document.querySelectorAll(
            '#route-table-wrap thead th, #api-table-wrap thead th, #resource-list, #failed-endpoint-list, #request-issue-list')]
          .flatMap(node => node.tagName === 'TBODY' ? [...node.closest('table').querySelectorAll('thead th')] : [node])
          .filter(th => !th.querySelector('button') && th.textContent.trim() !== 'Diagnostics')
          .map(th => th.textContent.trim())""")
        assert unsortable == [], unsortable
        for key in ("navigation_hierarchy", "discovery_sources", "details"):
            header = page.locator(f'[data-sort="{key}"]')
            assert await header.count() == 1, key
            await header.click()
            assert await header.evaluate("b => b.closest('th').getAttribute('aria-sort')") == "ascending", key
            await header.click()
            assert await header.evaluate("b => b.closest('th').getAttribute('aria-sort')") == "descending", key
        for key in ("traffic_role", "policies", "response_status_counts", "routes_using_endpoint"):
            assert await page.locator(f'[data-api-sort="{key}"]').count() == 1, key
        await page.evaluate("() => { routeSort = {key:'route_name', direction:1}; renderRows(); }")
        # Route-state funnel, identity-host callout and grouped diagnostics.
        await page.evaluate("""() => {
          const report = structuredClone(lastReport);
          report.summary.route_states = {DISCOVERED:2, VALIDATED:1, RENDERED:0, AUTHENTICATION_BLOCKED:2, TIMEOUT:1};
          Object.assign(report.summary, {routes_visited:4, routes_rendered:1, routes_application_validated:1});
          report.suggested_authentication_hosts = ['identity.example.net'];
          report.authentication_diagnostic_groups = [{reason:'AUTHENTICATION_HOSTS_REQUIRED', protocol:'AUTHENTICATION_FORM',
            source_host:'identity.example.net', destination_host:'identity.example.net', policy_reason:'READ_ONLY_MUTATION_POLICY',
            affects_authentication:true, occurrences:62, routes:['Reports','Billing'], suggested_authentication_host:'identity.example.net'}];
          report.authentication_diagnostics = [{reason:'AUTHENTICATION_HOSTS_REQUIRED'}];
          renderRouteStateOverview(report); renderAuthenticationAction(report); renderAuthenticationDiagnostics(report);
        }""")
        overview = page.locator("#route-state-overview")
        assert await overview.is_visible()
        overview_text = (await overview.inner_text()).lower()
        assert "validated" in overview_text and "sign-in blocked" in overview_text
        assert await page.locator("#authentication-action").is_visible()
        await page.locator("#authentication-hosts").fill("login.example.org")
        await page.locator("#approve-suggested-hosts").click()
        assert await page.locator("#authentication-hosts").input_value() == "login.example.org, identity.example.net"
        groups = page.locator("#authentication-diagnostic-list .diagnostic-group")
        assert await groups.count() == 1
        assert "62×" in await groups.first.inner_text()
        await page.locator("#authentication-hosts").fill("")
        await page.evaluate("() => { renderRouteStateOverview(lastReport); renderAuthenticationAction(lastReport); renderAuthenticationDiagnostics(lastReport); }")
        # Unverified POST endpoints can be reviewed and explicitly approved as read-only.
        await page.evaluate("""() => {
          const report = structuredClone(lastReport);
          report.api_inventory = [
            {method:'POST', host:'api.example.net', endpoint:'/v1/search', blocked_count:4, routes_using_endpoint:['Reports'],
             post_classifications:['POST_BLOCKED_BY_POLICY','POST_READ_ONLY_UNVERIFIED'], traffic_class:'BUSINESS_API'},
            {method:'POST', host:'api.example.net', endpoint:'/v1/items/{id}/lookup', blocked_count:2, routes_using_endpoint:['Items'],
             post_classifications:['POST_READ_ONLY_UNVERIFIED'], traffic_class:'BUSINESS_API'},
            {method:'POST', host:'login.example.net', endpoint:'/oauth/token', blocked_count:1,
             post_classifications:['POST_READ_ONLY_UNVERIFIED'], traffic_class:'AUTHENTICATION'},
          ];
          document.querySelectorAll('.read-post-operation').forEach((row) => row.remove());
          renderPostApprovalReview(report);
        }""")
        review = page.locator("#post-approval-action")
        assert await review.is_visible()
        assert await review.locator("[data-post-approval]").count() == 2  # authentication traffic is never offered
        assert not await review.locator("[data-post-approval]").first.is_checked()
        await review.locator("[data-post-approval]").nth(0).check()
        await review.locator("[data-post-approval]").nth(1).check()
        await page.locator("#approve-selected-posts").click()
        operations = await page.evaluate("approvedReadPostOperations()")
        assert {"method": "POST", "host": "api.example.net", "path": "/v1/search", "description": "Approved from scan review"} in operations
        assert {"method": "POST", "host": "api.example.net", "path_pattern": "/v1/items/{segment}/lookup", "description": "Approved from scan review"} in operations
        await page.evaluate("() => { document.querySelectorAll('.read-post-operation').forEach((row) => row.remove()); byId('read-post-settings').open = false; renderPostApprovalReview(lastReport); }")
        # Every data column of the failure and request-issue tables is sortable.
        assert await page.locator("[data-failed-sort]").count() == 9
        assert await page.locator("[data-issue-sort]").count() == 6
        assert await page.locator('[data-resource-sort="health"]').count() == 1
        for button, cells in (
            ('[data-failed-sort="endpoint"]', "#failed-endpoint-list tr td:nth-child(3) code"),
            ('[data-issue-sort="endpoint"]', "#request-issue-list tr td:nth-child(3) code"),
        ):
            header = page.locator(button)
            await header.click()
            ascending = await page.locator(cells).all_inner_texts()
            assert await header.evaluate("b => b.closest('th').getAttribute('aria-sort')") == "ascending"
            await header.click()
            descending = await page.locator(cells).all_inner_texts()
            assert await header.evaluate("b => b.closest('th').getAttribute('aria-sort')") == "descending"
            assert len(set(ascending)) > 1 and descending == list(reversed(ascending)), (button, ascending, descending)
        await page.locator('[data-failed-sort="affected"]').click()
        affected = [int(value) for value in await page.locator("#failed-endpoint-list tr td:nth-child(7)").all_inner_texts()]
        assert affected == sorted(affected)
        interrupted_row = page.locator("#failed-endpoint-list tr").filter(has_text="/interrupted.js")
        assert await interrupted_row.locator("td").nth(5).text_content() == "RESPONSE_BODY_FAILURE"
        gateway_row = page.locator("#failed-endpoint-list tr").filter(has_text="/remote<configuration>.json")
        assert await gateway_row.locator("td").nth(6).text_content() == "1"
        await gateway_row.get_by_role("button", name="Inspect failure").click()
        failure_evidence = await page.locator("#evidence-content").text_content()
        assert '"502": 1' in failure_evidence and '"INCOMPLETE": 1' in failure_evidence
        assert "synthetic-private-value" not in failure_evidence
        await page.locator("#evidence-close").click()
        await page.evaluate("""() => {
          lastReport.api_inventory = window.failureInventoryOriginal.apis;
          lastReport.resource_inventory = window.failureInventoryOriginal.resources;
          delete window.failureInventoryOriginal;
          renderFailedEndpoints();
        }""")
        assert "NAVIGATION_CONTROLS_UNRESOLVED" in await page.locator("#navigation-coverage-limitations").text_content()
        await page.locator("#navigation-explorer > summary").click()
        assert "Operations" in await page.locator("#navigation-tree").text_content()
        assert "Associated APIs (6)" in await page.locator("#navigation-tree").text_content()
        await page.locator("#navigation-tree details > summary").first.click()
        await page.locator('[data-navigation-route="0"]').click()
        assert "Inspect: Health" in await page.locator("#route-inspector-title").text_content()
        await page.locator("#route-inspector-close").click()
        await page.locator("#navigation-explorer > summary").click()
        assert await page.locator("#api-lifecycle-api_responses_completed").text_content() == "10"
        assert await page.locator("#api-lifecycle-api_requests_not_actively_tested").text_content() == "15"
        assert await page.get_by_role("button", name="Show Scan duration evidence").locator("strong").inner_text() == "8.5s"
        assert await page.locator("#post-summary-observed_calls").inner_text() == "11"
        assert await page.locator("#post-summary-approved_read_only_calls").inner_text() == "9"
        assert await page.locator("#post-summary-executed_approved_calls").inner_text() == "8"
        await page.evaluate("delete lastReport.summary.total_scan_duration_ms; renderReport(lastReport)")
        assert await page.get_by_role("button", name="Show Scan duration evidence").locator("strong").inner_text() == "175ms"
        await page.evaluate("lastReport.summary.total_scan_duration_ms = 8500; renderReport(lastReport)")
        await page.evaluate("""() => {
          window.accessOriginalReport = lastReport;
          const baseline = lastReport.results[0];
          renderReport({...lastReport, summary:{...lastReport.summary, access_issues:2, auth_issues:1},
            results:[baseline, ...['ACCESS_RESTRICTED','CHALLENGE_REQUIRED','AUTH_REQUIRED'].map((classification,index) =>
              ({...baseline, route_id:`access-fixture-${index}`, route_name:classification,
                classification, passed:false, validation_status:'NOT_TESTED',
                authentication_status:index===2?'AUTH_REQUIRED':'NOT_TESTED',
                coverage_detail:'Application coverage is limited; authentication was not established.'}))]});
        }""")
        assert await page.get_by_role("button", name="Show Auth issues evidence").locator("strong").inner_text() == "1"
        assert await page.get_by_role("button", name="Show Access / challenges evidence").locator("strong").inner_text() == "2"
        await page.get_by_role("button", name="Show Access / challenges evidence").click()
        assert await page.locator("#result-list .route-row").count() == 2
        assert await page.locator("#result-list .coverage-limitation").count() == 2
        await page.get_by_role("button", name="Show Failed evidence").click()
        assert await page.locator("#result-list .route-row").count() == 0
        await page.get_by_role("button", name="Show Auth issues evidence").click()
        assert await page.locator("#result-list .route-name-cell strong").all_text_contents() == ["AUTH_REQUIRED"]
        await page.evaluate("renderReport(window.accessOriginalReport); delete window.accessOriginalReport")
        await page.evaluate("""() => {
          window.uiViewOriginalReport = lastReport;
          const baseline = lastReport.results[0];
          renderReport({...lastReport, results:[baseline, ...['Service reports','Recent activity'].map((name,index) =>
            ({...baseline, route_id:`UI_VIEW_fixture_${index}`, view_type:'UI_TAB',
              route_name:name,navigation_type:'UI_VIEW_ACTIVATION'}))]});
        }""")
        assert await page.locator("#result-list .route-row").count() == 3
        await page.locator("#navigation-filter").select_option("UI_VIEW_ACTIVATION")
        assert await page.locator("#result-list .route-name-cell strong").all_text_contents() == ["Recent activity", "Service reports"]
        await page.locator("#result-list .route-inspect").first.click()
        await page.locator("#route-inspector .inspect-raw > summary").click()
        assert "UI_VIEW_fixture_1" in await page.locator("#route-inspector").inner_text()
        await page.evaluate("renderReport(window.uiViewOriginalReport); delete window.uiViewOriginalReport")
        # Observed navigation outcomes: dialogs, no-change activations and
        # out-of-scope destinations are labelled, filterable and not failures.
        await page.evaluate("""() => {
          window.outcomeOriginalReport = lastReport;
          const baseline = lastReport.results[0];
          renderReport({...lastReport, summary:{...lastReport.summary, external_destinations_discovered:1},
            session:{automatic_renewals:2, renewal_hosts:['identity.example.test']},
            route_inventory:[baseline,
              {...baseline, route_id:'UI_VIEW_dialog', route_name:'Account details', navigation_type:'UI_VIEW_ACTIVATION',
               navigation_outcome:'DIALOG_ACTIVATION', route_state:'VALIDATED'},
              {...baseline, route_id:'UI_VIEW_same', route_name:'Overview again', navigation_type:'UI_VIEW_ACTIVATION',
               navigation_outcome:'NO_OBSERVABLE_CHANGE', route_state:'NO_OBSERVABLE_CHANGE', classification:'NO_OBSERVABLE_CHANGE',
               timeout_diagnostics:{content_changed:false, url_changed:false, elapsed_ms:5012}},
              {...baseline, route_id:'https://partner.example.test/', route_name:'Partner application', status:null,
               navigation_outcome:'EXTERNAL_NAVIGATION', route_state:'SKIPPED_OUT_OF_SCOPE',
               classification:'EXTERNAL_DESTINATION_DISCOVERED', validation_status:'SKIPPED_OUT_OF_SCOPE',
               page_load_status:'NOT_TESTED', failure_reason:'VALIDATION_SKIPPED_OUT_OF_SCOPE'}]});
        }""")
        assert "Dialog" in await page.locator("#result-list .outcome-chip").all_text_contents()
        assert await page.get_by_role("button", name="Show Session renewals evidence").is_visible()
        assert await page.locator("[data-summary-action='out-of-scope'] strong").inner_text() == "1"
        await page.locator("#result-filter").select_option("out-of-scope")
        assert await page.locator("#result-list .route-name-cell strong").all_text_contents() == ["Partner application"]
        await page.locator("#result-filter").select_option("no-change")
        assert await page.locator("#result-list .route-name-cell strong").all_text_contents() == ["Overview again"]
        await page.locator("#result-list .route-inspect").first.click()
        assert "content_changed" in await page.locator("#route-inspector").inner_text()
        await page.locator("#result-filter").select_option("all")
        await page.locator("#navigation-filter").select_option("DIALOG_ACTIVATION")
        assert await page.locator("#result-list .route-name-cell strong").all_text_contents() == ["Account details"]
        await page.locator("#navigation-filter").select_option("all")
        await page.evaluate("renderReport(window.outcomeOriginalReport); delete window.outcomeOriginalReport")
        # All discovered logical routes remain visible even when execution limits
        # prevented validation. They must never be presented as target failures.
        await page.evaluate("""() => {
          window.inventoryOriginalReport = lastReport;
          const validated = lastReport.results[0];
          renderReport({...lastReport, route_inventory:[validated,
            {...validated,route_id:'queued-view',route_name:'Pending reports',classification:'NOT_TESTED',
              validation_status:'NOT_TESTED',page_load_status:'NOT_TESTED',status:null,
              parent_route_name:'Reports',navigation_hierarchy:['Operations','Reports','Pending reports'],
              warning_reasons:[],failure_reason:'Maximum route limit reached before activation.'},
            {...validated,route_id:'skipped-view',route_name:'Skipped reports',classification:'SKIPPED',
              validation_status:'NOT_TESTED',page_load_status:'NOT_TESTED',status:null,
              parent_route_name:'Reports',navigation_hierarchy:['Operations','Reports','Skipped reports'],
              warning_reasons:[],failure_reason:'Maximum discovery depth reached.'}]});
        }""")
        assert await page.locator("#result-list .route-row").count() == 3
        assert await page.locator("#navigation-tree .navigation-view").count() == 3
        assert await page.locator("#navigation-tree > li > details > ul > li:not(.navigation-view) > details > summary").all_text_contents() == ["Reports"]
        await page.locator("#result-filter").select_option("not-tested")
        assert await page.locator("#result-list .route-row").count() == 2
        assert "Maximum route limit reached" in await page.locator("#result-list").text_content()
        await page.locator("#result-filter").select_option("failure")
        assert await page.locator("#result-list .route-row").count() == 0
        await page.locator("#result-filter").select_option("SKIPPED")
        assert await page.locator("#result-list .route-name-cell strong").text_content() == "Skipped reports"
        await page.locator("#result-filter").select_option("all")
        await page.get_by_role("button", name="Show Validated routes evidence").click()
        assert await page.locator("#result-list .route-row").count() == 1
        await page.get_by_role("button", name="Show Discovered routes evidence").click()
        assert await page.locator("#result-list .route-row").count() == 3
        await page.evaluate("renderReport(window.inventoryOriginalReport); delete window.inventoryOriginalReport")
        route_panel = page.locator("#route-results-panel")
        route_handle = page.locator("#route-results-resize")
        # Restoring the report starts its intentional smooth document scroll.
        # Stop that animation before measuring screen coordinates for a drag;
        # otherwise the handle can move between bounding_box and pointerdown.
        await page.evaluate("window.scrollTo({top: window.scrollY, behavior: 'instant'})")
        await route_handle.evaluate(
            "element => element.scrollIntoView({behavior:'instant', block:'center'})"
        )
        initial_route_height = await route_panel.evaluate("element => element.getBoundingClientRect().height")
        handle_box = await route_handle.bounding_box()
        await page.mouse.move(handle_box["x"] + handle_box["width"] / 2, handle_box["y"] + handle_box["height"] / 2)
        await page.mouse.down()
        await page.mouse.move(handle_box["x"] + handle_box["width"] / 2, handle_box["y"] + handle_box["height"] / 2 - 100, steps=5)
        await page.mouse.up()
        resized_route_height = await route_panel.evaluate("element => element.getBoundingClientRect().height")
        assert abs(resized_route_height - (initial_route_height - 100)) <= 2, (
            initial_route_height, resized_route_height, handle_box
        )
        await route_handle.press("ArrowDown")
        route_panel_height = await route_panel.evaluate("element => element.getBoundingClientRect().height")
        assert abs(route_panel_height - (resized_route_height + 25)) <= 2
        assert int(await route_handle.get_attribute("aria-valuenow")) == round(route_panel_height)
        await page.locator("#route-results-expand").click()
        assert await page.locator("#route-results-expand").inner_text() == "Collapse"
        assert await route_panel.evaluate("element => element.getBoundingClientRect().height") > route_panel_height
        await page.locator("#route-results-expand").click()
        assert abs(await route_panel.evaluate("element => element.getBoundingClientRect().height") - route_panel_height) <= 2
        await page.locator("#route-results-fullscreen").click()
        assert await page.locator("#route-results-dialog").evaluate("element => element.open && element.matches(':modal')")
        assert await route_panel.evaluate("element => element.clientHeight >= window.innerHeight - 2")
        await page.locator("#route-results-close").click()
        assert abs(await route_panel.evaluate("element => element.getBoundingClientRect().height") - route_panel_height) <= 2
        await page.locator("#route-results-fullscreen").click()
        await page.keyboard.press("Escape")
        assert not await page.locator("#route-results-dialog").evaluate("element => element.open")
        assert await page.locator("#route-results-fullscreen").evaluate("element => document.activeElement === element")
        assert "Coverage: PARTIAL" in await page.locator("#coverage").text_content()
        assert "Execution: FINISHED" in await page.locator("#coverage").text_content()
        await page.get_by_role("button", name="Show Healthy evidence", exact=True).click()
        assert await page.locator("#result-list .route-row").count() == 1
        await page.evaluate("activeDrilldown = 'all'; renderRows()")
        assert await page.locator(".metric").count() >= 10
        assert await page.locator("#api-list tr").count() == 6
        assert await page.locator("#api-method-filter option").all_text_contents() == [
            "All methods", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT",
        ]
        diagnostic_values = {
            "total_http_requests_observed": "24", "post_requests_observed": "11",
            "post_requests_allowed": "9", "post_requests_blocked": "2",
            "approved_read_only_post_endpoints": "1", "unverified_post_endpoints": "2",
            "post_requests_without_completed_responses": "3", "unique_post_endpoints_reported": "2",
        }
        for name, expected in diagnostic_values.items():
            assert await page.locator(f"#post-diagnostic-{name}").text_content() == expected
        await page.evaluate("window.savedPostDiagnostics = lastReport.summary.post_diagnostics; delete lastReport.summary.post_diagnostics; renderApiInventory()")
        assert await page.locator("#post-diagnostic-total_http_requests_observed").text_content() == "Not recorded"
        await page.evaluate("lastReport.summary.post_diagnostics = window.savedPostDiagnostics; delete window.savedPostDiagnostics; renderApiInventory()")
        await page.locator("#api-method-filter").select_option("OPTIONS")
        assert await page.locator("#api-list .empty-table").text_content() == "No API requests match these filters."
        await page.locator("#api-method-filter").select_option("POST")
        assert await page.locator("#api-list tr").count() == 2
        assert await page.locator("#api-list tr td:first-child").all_text_contents() == ["POST", "POST"]
        query_row = page.locator("#api-list tr").filter(has=page.locator("button.api-endpoint", has_text="/query"))
        assert await query_row.locator(".api-response-status-cell").text_content() == "200 (8), 401 (1)"
        assert await query_row.locator(".api-failure-count-cell").text_content() == "1"
        assert await query_row.locator(".api-associated-routes-cell").text_content() == "Health"
        assert await query_row.locator(".api-auth-class-cell").text_content() == "NOT_AUTHENTICATION"
        assert "POST_READ_ONLY_APPROVED" in await query_row.locator(".api-post-class-cell").text_content()
        blocked_post_row = page.locator("#api-list tr").filter(has=page.locator("button.api-endpoint", has_text="/blocked/0"))
        assert await blocked_post_row.locator(".dimension-state").text_content() == "BLOCKED_BY_POLICY"
        assert "POST_BLOCKED_BY_POLICY" in await blocked_post_row.locator(".api-post-class-cell").text_content()
        await page.locator("#api-method-filter").select_option("all")
        await page.evaluate("""() => {
          const challenge = lastReport.api_inventory.find(item => item.endpoint === '/blocked/0');
          Object.assign(challenge, {traffic_role:'CHALLENGE',traffic_roles:{CHALLENGE:1},observed_calls:1,
            allowed_calls:0,blocked_calls:1,sent_calls:0,responded_calls:0,completed_calls:0,
            failed_calls:0,canceled_calls:0,incomplete_calls:0});
          lastReport.api_inventory.find(item => item.endpoint === '/query').traffic_role = 'APPLICATION_API';
          renderApiInventory();
        }""")
        await page.locator("#api-role-filter").select_option("CHALLENGE")
        assert await page.locator("#api-list tr").count() == 1
        assert await page.locator("#api-list .api-role-cell").text_content() == "CHALLENGE"
        assert "BLOCKED_BY_POLICY" in await page.locator("#api-list").text_content()
        await page.locator("#api-list .api-endpoint").click()
        lifecycle_section = page.locator("#evidence-content .inspect-section").filter(
            has=page.get_by_role("heading", name="Request lifecycle", exact=True),
        )
        lifecycle = await lifecycle_section.locator("dl").evaluate("""element =>
          Object.fromEntries([...element.children].map(row => [row.querySelector('dt').textContent, row.querySelector('dd').textContent]))
        """)
        assert lifecycle["observed"] == "1"
        assert lifecycle["blocked"] == "1"
        assert lifecycle["sent"] == "0"
        assert lifecycle["completed"] == "0"
        assert lifecycle["incomplete"] == "0"
        await page.locator("#evidence-close").click()
        await page.locator("#api-role-filter").select_option("all")
        await page.get_by_role("button", name="Show Business APIs evidence").click()
        assert await page.locator("#api-role-filter").input_value() == "APPLICATION_API"
        assert await page.locator("#api-list .api-endpoint").all_text_contents() == ["/query"]
        assert await page.locator("#api-list .api-validation-cell").text_content() == "PARTIAL"
        assert await page.locator("#api-list .api-active-test-cell").text_content() == "NOT_ACTIVELY_TESTED"
        assert "one call was blocked" in await page.locator("#api-list .api-validation-reason-cell").text_content()
        await page.get_by_role("button", name="Show Unique APIs observed evidence").click()
        await page.wait_for_function("document.querySelectorAll('#api-list tr').length === 6")
        await page.locator("#api-lifecycle-filter").select_option("BLOCKED_BY_POLICY")
        assert await page.locator("#api-list tr").count() == 4
        await page.locator("#api-lifecycle-filter").select_option("all")
        await page.locator("#api-failure-type-filter").select_option("HTTP_4XX")
        assert await page.locator("#api-list .api-endpoint").all_text_contents() == ["/query"]
        await page.locator("#api-failure-type-filter").select_option("POLICY_BLOCKED")
        assert await page.locator("#api-list tr").count() == 5
        await page.locator("#api-failure-type-filter").select_option("all")
        await page.locator("#api-response-filter").select_option("none")
        assert await page.locator("#api-list tr").count() == 4
        await page.locator("#api-response-filter").select_option("200")
        assert await page.locator("#api-list tr").count() == 2
        await page.locator("#api-response-filter").select_option("401")
        assert await page.locator("#api-list .api-endpoint").all_text_contents() == ["/query"]
        await page.locator("#api-response-filter").select_option("all")
        await page.locator("#api-lifecycle-filter").select_option("NOT_ACTIVELY_TESTED")
        assert await page.locator("#api-list tr").count() == 6
        await page.locator("#api-lifecycle-filter").select_option("all")
        await page.locator("#api-policy-filter").select_option("blocked")
        assert await page.locator("#api-list tr").count() == 5
        await page.locator("#api-policy-filter").select_option("all")
        await page.locator("#api-policy-filter").select_option("approved-post")
        assert await page.locator("#api-list tr").count() == 1
        assert "APPROVED_READ_ONLY" in await page.locator("#api-list").text_content()
        assert "APPROVED_READ_POST" not in await page.locator("#api-list .api-policy-cell").text_content()
        assert await page.evaluate("apiDisplayPolicies({policies:['APPROVED_READ_POST','READ_ONLY_BLOCK'],policy_classifications:['APPROVED_READ_ONLY','READ_ONLY_BLOCKED'],classification_counts:{BLOCKED_MUTATION:1}})") == ["APPROVED_READ_ONLY", "READ_ONLY_BLOCKED"]
        # Saved older reports have only internal policy names, not the new
        # canonical policy_classifications field. They must filter identically.
        await page.evaluate("""() => {
          const post = lastReport.api_inventory.find(item => item.endpoint === '/query');
          delete post.policy_classifications; delete post.classification_counts;
          renderApiInventory();
        }""")
        assert await page.locator("#api-list tr").count() == 1
        assert "/query" in await page.locator("#api-list").text_content()
        assert await page.locator("#api-list .api-policy-cell").text_content() == "APPROVED_READ_ONLY"
        await page.evaluate("""() => {
          const post = lastReport.api_inventory.find(item => item.endpoint === '/query');
          delete post.policies; post.classification_counts = {APPROVED_READ_POST:9};
          renderApiInventory();
        }""")
        assert await page.locator("#api-list tr").count() == 1
        assert await page.locator("#api-list .api-policy-cell").text_content() == "APPROVED_READ_ONLY"
        await page.evaluate("""() => {
          const post = lastReport.api_inventory.find(item => item.endpoint === '/query');
          post.policies = ['APPROVED_READ_POST']; post.policy_classifications = ['APPROVED_READ_ONLY'];
          post.classification_counts = {APPROVED_READ_POST:9,BLOCKED_MUTATION:1};
          renderApiInventory();
        }""")
        await page.locator("#api-policy-filter").select_option("target-failures")
        assert await page.locator("#api-list tr").count() == 1
        assert "/query" in await page.locator("#api-list").text_content()
        await page.locator("#api-policy-filter").select_option("all")
        # Target-failure filtering must use HTTP/transport evidence: mixed
        # successful/policy-blocked attempts can legitimately have WARNING health.
        await page.evaluate("""() => {
          window.targetFailureOriginal = {apis:lastReport.api_inventory, occurrences:lastReport.api_request_occurrences};
          lastReport.api_inventory = [...lastReport.api_inventory,
            {method:'GET',host:'api.example.net',endpoint:'/policy-success',calls:2,
              status_2xx:1,status_4xx:0,status_5xx:0,network_failures:0,response_body_failures:0,
              allowed_calls:1,blocked_count:1,blocked_calls:1,completed_calls:1,
              health:'HEALTHY',observation_outcome:'WARNING',failure_count:0,target_failure_count:0},
            {method:'GET',host:'api.example.net',endpoint:'/http-unfinished',calls:2,
              status_2xx:0,status_4xx:0,status_5xx:1,network_failures:1,response_body_failures:0,
              allowed_calls:2,blocked_count:0,completed_calls:0,incomplete_calls:1,
              health:'INCOMPLETE',observation_outcome:'INCOMPLETE',failure_count:2,target_failure_count:2}];
          lastReport.api_request_occurrences = [
            {request_id:'request-501',method:'GET',host:'api.example.net',endpoint:'/http-unfinished',
              route_activation_id:'activation-9',source_page_id:'page-1',source_frame_id:'frame-1',
              initiating_route:'https://portal.example/#/reports?token=synthetic-occurrence-secret',
              phase:'ROUTE_VALIDATION',traffic_role:'APPLICATION_API',policy_decision:'ALLOW',
              policy_classification:'SAFE_METHOD',request_dispatched:true,response_seen:true,
              response_status:503,response_completed:false,lifecycle_status:'INCOMPLETE',
              incomplete_reason:'RESPONSE_BODY_NOT_COMPLETED',observed_at:'2026-10-12T14:00:00Z',
              url:'https://api.example.net/http-unfinished?token=synthetic-occurrence-secret',
              headers:{Authorization:'Bearer synthetic-occurrence-secret'},body:'synthetic-occurrence-secret'},
            {request_id:'request-502',method:'GET',host:'api.example.net',endpoint:'/http-unfinished',
              route_activation_id:'activation-10',initiating_route:'https://portal.example/#/nested?arbitrary=synthetic-occurrence-secret',
              request_dispatched:true,response_seen:false,response_completed:false,lifecycle_status:'FAILED',
              failure_category:'NETWORK_FAILURE',error:'net::ERR_TIMED_OUT https://api.example.net/?token=synthetic-occurrence-secret'},
            {request_id:'request-503',method:'GET',host:'api.example.net',endpoint:'/policy-success',
              initiating_route:'/health?token=synthetic-occurrence-secret',policy_decision:'BLOCK',
              block_reason:'NETWORK_POLICY',blocked_by_validator:true,lifecycle_status:'BLOCKED',
              authentication_diagnostic:{reason:'AUTHENTICATION_HOSTS_REQUIRED',protocol:'OAUTH_TOKEN',
                source_host:'portal.example',destination_host:'identity.example.net',source_approved:true,
                destination_approved:false,flow_active:false,affects_authentication:true,policy_reason:'NETWORK_POLICY',
                body:'synthetic-occurrence-secret',source_url:'https://portal.example/?token=synthetic-occurrence-secret'}}];
          renderApiInventory(); renderFailedEndpoints();
        }""")
        await page.locator("#api-failed-only").check()
        assert set(await page.locator("#api-list .api-endpoint").all_text_contents()) == {"/query", "/http-unfinished"}
        await page.locator("#api-list .api-endpoint").filter(has_text="/http-unfinished").click()
        occurrence_text = await page.locator("#evidence-content").text_content()
        for expected in ("request-501", "activation-9", "#/reports", "request-502", "net::ERR_TIMED_OUT", "RESPONSE_BODY_NOT_COMPLETED"):
            assert expected in occurrence_text, expected
        for excluded in ("synthetic-occurrence-secret", "request-503", "Authorization"):
            assert excluded not in occurrence_text, excluded
        await page.locator("#evidence-close").click()
        await page.get_by_role("button", name="Show API failures evidence").click()
        assert set(await page.locator("#api-list .api-endpoint").all_text_contents()) == {"/query", "/http-unfinished"}
        await page.locator("#failed-endpoint-list tr").filter(has_text="/http-unfinished").get_by_role("button", name="Inspect failure").click()
        failure_text = await page.locator("#evidence-content").text_content()
        assert "request-501" in failure_text and "net::ERR_TIMED_OUT" in failure_text
        assert "synthetic-occurrence-secret" not in failure_text
        await page.locator("#evidence-close").click()
        await page.get_by_role("button", name="Show Unique APIs observed evidence").click()
        await page.locator("#api-list .api-endpoint").filter(has_text="/policy-success").click()
        blocked_occurrence_text = await page.locator("#evidence-content").text_content()
        assert "request-503" in blocked_occurrence_text and "NETWORK_POLICY" in blocked_occurrence_text
        assert "AUTHENTICATION_HOSTS_REQUIRED" in blocked_occurrence_text and "identity.example.net" in blocked_occurrence_text
        assert "synthetic-occurrence-secret" not in blocked_occurrence_text
        await page.locator("#evidence-close").click()
        await page.evaluate("""() => {
          lastReport.api_inventory = window.targetFailureOriginal.apis;
          lastReport.api_request_occurrences = window.targetFailureOriginal.occurrences;
          delete window.targetFailureOriginal; renderApiInventory(); renderFailedEndpoints();
        }""")
        await page.evaluate("window.savedInventory = lastReport.api_inventory; lastReport.api_inventory = lastReport.api_inventory.filter(item => item.method !== 'POST'); updateApiMethodFilter(lastReport.api_inventory)")
        await page.locator("#api-method-filter").select_option("POST")
        assert await page.locator("#api-list .empty-table").text_content() == "No POST requests were observed for this scan."
        await page.evaluate("lastReport.api_inventory = window.savedInventory; delete window.savedInventory; updateApiMethodFilter(lastReport.api_inventory)")
        await page.locator("#api-method-filter").select_option("all")
        assert await page.locator("#api-list .blocked-by-validator").count() == 4
        await page.evaluate("window.lifecycleInventory = lastReport.api_inventory")
        for outcome in ("INCOMPLETE", "CANCELED"):
            await page.evaluate("""outcome => {
              lastReport.api_inventory = [{...window.lifecycleInventory[0],
                health:'NOT_EXECUTED',observation_outcome:outcome,observation_status:outcome,
                status_2xx:0,response_status_counts:{},validation_outcome:'INCOMPLETE',
                validation_reason:outcome === 'INCOMPLETE' ? 'No completed response was observed.' : 'The browser canceled this request.',
                sent_calls:1,responded_calls:0,completed_calls:0,failed_calls:0,
                incomplete_calls:outcome === 'INCOMPLETE' ? 1 : 0,
                canceled_calls:outcome === 'CANCELED' ? 1 : 0}];
              renderApiInventory();
            }""", outcome)
            assert await page.locator("#api-list .dimension-state").text_content() == outcome
            assert "NOT_EXECUTED" not in await page.locator("#api-list").text_content()
            assert await page.locator("#api-list .api-validation-cell").text_content() == "INCOMPLETE"
            await page.locator("#api-lifecycle-filter").select_option(outcome)
            assert await page.locator("#api-list .api-endpoint").count() == 1
            await page.locator("#api-response-filter").select_option("none")
            assert await page.locator("#api-list .api-endpoint").count() == 1
            await page.locator("#api-lifecycle-filter").select_option("all")
            await page.locator("#api-response-filter").select_option("all")
            await page.locator("#api-list .api-endpoint").click()
            lifecycle_section = page.locator("#evidence-content .inspect-section").filter(
                has=page.get_by_role("heading", name="Request lifecycle", exact=True),
            )
            lifecycle = await lifecycle_section.locator("dl").evaluate("""element =>
              Object.fromEntries([...element.children].map(row => [row.querySelector('dt').textContent, row.querySelector('dd').textContent]))
            """)
            assert lifecycle["sent"] == "1" and lifecycle["completed"] == "0"
            assert lifecycle["incomplete" if outcome == "INCOMPLETE" else "canceled"] == "1"
            await page.locator("#evidence-close").click()
        await page.evaluate("lastReport.api_inventory = window.lifecycleInventory; delete window.lifecycleInventory; renderApiInventory()")
        assert await page.locator("#api-table-wrap table").get_attribute("data-density") == "compact"
        await page.locator("#api-density").select_option("comfortable")
        assert await page.locator("#api-table-wrap table").get_attribute("data-density") == "comfortable"
        await page.locator("#api-density").select_option("compact")
        assert "excludes blocked" in await page.locator('[data-api-sort="average_duration_ms"]').evaluate("element => element.closest('th').title")
        assert await page.locator('[data-api-sort="application_bootstrap_phase_count"]').text_content() == "Bootstrap Calls"
        assert await page.locator('[data-api-sort="average_duration_ms"]').text_content() == "Average Time (ms)"
        assert await page.locator('[data-api-sort="worst_duration_ms"]').text_content() == "Worst Time (ms)"
        await page.locator("#api-columns > summary").click()
        assert await page.locator("#api-columns input[type=checkbox]").count() == 30
        await page.locator('[data-column-kind="api"][data-column-key="validation_reason"]').uncheck()
        assert not await page.locator("#api-list .api-validation-reason-cell").first.is_visible()
        await page.locator('[data-column-kind="api"][data-column-key="validation_reason"]').check()
        screenshot_base, screenshot_extension = os.path.splitext(screenshot)
        await page.screenshot(path=f"{screenshot_base}-columns{screenshot_extension or '.png'}")
        await page.locator('[data-column-kind="api"][data-column-key="host"]').uncheck()
        assert not await page.locator('[data-api-sort="host"]').is_visible()
        assert await page.locator('[data-sort="route_name"]').is_visible()
        await page.locator('#api-columns [data-column-action="clear"]').click()
        assert await page.locator('[data-api-sort="method"]').is_visible()
        assert await page.locator('[data-api-sort="endpoint"]').is_visible()
        assert not await page.locator('[data-api-sort="calls"]').is_visible()
        await page.locator('#api-columns [data-column-action="all"]').click()
        assert await page.locator('[data-api-sort="calls"]').is_visible()
        await page.locator('[data-column-kind="api"][data-column-key="host"]').uncheck()
        await page.locator("#api-columns > summary").click()
        await page.locator("#route-columns > summary").click()
        await page.locator('[data-column-kind="route"][data-column-key="authentication_status"]').uncheck()
        assert not await page.locator('[data-sort="authentication_status"]').is_visible()
        assert await page.locator('[data-api-sort="authentication_phase_count"]').is_visible()
        await page.locator("#route-columns > summary").click()
        saved_report = await page.evaluate("lastReport")
        # Simulate an older release preference set. New POST-evidence columns
        # must remain visible unless explicitly disabled.
        await page.evaluate("localStorage.setItem('portal-validator.api-columns', JSON.stringify({host:false}))")
        await page.reload(wait_until="networkidle")
        await page.evaluate("report => renderReport(report)", saved_report)
        assert abs(await route_panel.evaluate("element => element.getBoundingClientRect().height") - route_panel_height) <= 2
        assert not await page.locator('[data-api-sort="host"]').is_visible()
        assert not await page.locator('[data-sort="authentication_status"]').is_visible()
        assert await page.locator("#api-table-wrap th").last.text_content() == "Traffic class"
        assert await page.locator("#api-table-wrap th").last.is_visible()
        for kind in ("api", "route"):
            await page.locator(f"#{kind}-columns > summary").click()
            await page.locator(f'#{kind}-columns [data-column-action="reset"]').click()
            await page.locator(f"#{kind}-columns > summary").click()
        assert await page.locator('[data-api-sort="host"]').is_visible()
        assert await page.locator('[data-sort="authentication_status"]').is_visible()
        # Inspect is outside the table's clipping/scroll context, and presents
        # selected server-sanitized evidence instead of credential form values.
        await page.evaluate("""() => {
          const route = lastReport.results[0];
          route.storage_state = {cookies:[{value:'do-not-export-cookie'}]};
          route.authorization = 'do-not-export-authorization';
          route.page_errors = ['Long diagnostic: ' + 'detail '.repeat(500) + 'END_OF_DIAGNOSTIC'];
          route.requested_url = 'https://portal.example.com/health?code=%5BREDACTED%5D';
          Object.defineProperty(navigator, 'clipboard', {configurable:true,
            value:{writeText:async value => {window.copiedRouteDiagnostics = value;}}});
          renderRows();
        }""")
        inspect = page.locator("#result-list .route-inspect").first
        await inspect.click()
        assert await inspect.get_attribute("aria-expanded") == "true"
        assert await page.locator("#route-inspector").is_visible()
        assert "END_OF_DIAGNOSTIC" in await page.locator("#route-inspector-content").inner_text()
        assert await page.locator("#route-inspector-content pre").first.evaluate("element => getComputedStyle(element).whiteSpace") == "pre-wrap"
        assert await page.locator("#route-inspector-content h4").all_text_contents() == [
            "1. Overview", "2. Page load", "3. Navigation", "4. Authentication",
            "5. APIs", "6. Resources", "7. Console", "8. TLS", "9. Security headers",
            "Performance",
        ]
        assert await page.locator("#route-inspector").evaluate(
            "element => element.getBoundingClientRect().width > document.querySelector('#results').clientWidth - 60"
        )
        initial_height = await page.locator("#route-inspector").evaluate("element => element.clientHeight")
        await page.locator("#route-inspector-resize").press("ArrowDown")
        resized_inspect_height = await page.locator("#route-inspector").evaluate("element => element.clientHeight")
        assert resized_inspect_height > initial_height
        await page.locator("#route-inspector-expand").click()
        assert await page.locator("#route-inspector-expand").text_content() == "Collapse"
        assert await page.locator("#route-inspector").evaluate("element => element.clientHeight") > initial_height
        assert await page.locator("#route-inspector").evaluate("element => getComputedStyle(element).resize") == "vertical"
        # Cancel the intentional outer smooth scroll and let panel resize/layout
        # callbacks settle. Measure inner-scroll isolation in one browser task,
        # including subsequent rendering frames, not separate CDP round trips
        # that can mistake pre-existing animation/layout for scroll coupling.
        scroll_isolation = await page.locator("#route-inspector-content").evaluate("""async element => {
          const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
          window.scrollTo({top: window.scrollY, behavior: 'instant'});
          await frame();
          await frame();
          const before = window.scrollY;
          element.scrollTop = 300;
          const innerScrolled = element.scrollTop > 0 && element.scrollHeight > element.clientHeight;
          await frame();
          await frame();
          return {before, after:window.scrollY, innerScrolled};
        }""")
        assert scroll_isolation["innerScrolled"], scroll_isolation
        assert scroll_isolation["after"] == scroll_isolation["before"], scroll_isolation
        await page.locator("#route-inspector-copy").click()
        copied = await page.evaluate("window.copiedRouteDiagnostics")
        assert "[REDACTED]" in copied or "%5BREDACTED%5D" in copied
        assert "do-not-export" not in copied
        assert "storage_state" not in copied
        assert "authorization" not in copied
        async with page.expect_download() as route_download:
            await page.locator("#route-inspector-download").click()
        downloaded = await route_download.value
        assert downloaded.suggested_filename == "portal-route-diagnostics.json"
        assert json.loads(Path(await downloaded.path()).read_text(encoding="utf-8")) == json.loads(copied)
        await page.locator("#route-inspector-fullscreen").click()
        assert await page.locator("#route-inspector-dialog").evaluate("element => element.open && element.matches(':modal')")
        assert await page.locator("#route-inspector").evaluate("element => element.clientHeight >= window.innerHeight - 2")
        # Native dialog keeps keyboard focus inside diagnostics.
        await page.locator("#route-inspector-content").focus()
        await page.keyboard.press("Tab")
        assert await page.locator("#route-inspector-dialog").evaluate("element => element.contains(document.activeElement)")
        await page.keyboard.press("Escape")
        assert not await page.locator("#route-inspector").is_visible()
        assert not await page.locator("#route-inspector-dialog").evaluate("element => element.open")
        assert await inspect.evaluate("element => document.activeElement === element")
        assert await inspect.get_attribute("aria-expanded") == "false"
        await inspect.press("Enter")
        # Closing a route or modal must not discard the user's panel size.
        assert await page.locator("#route-inspector-expand").text_content() == "Collapse"
        await page.locator("#route-inspector-expand").click()
        assert await page.locator("#route-inspector-expand").text_content() == "Expand"
        assert await page.locator("#route-inspector").evaluate("element => element.clientHeight") == resized_inspect_height
        await page.locator("#route-inspector-close").click()
        assert await inspect.evaluate("element => document.activeElement === element")
        await page.evaluate("delete lastReport.results[0].storage_state; delete lastReport.results[0].authorization")
        await page.locator(".warning-count").click()
        assert "CONSOLE_WARNING" in await page.locator("#evidence-content").text_content()
        assert "Optional component emitted a warning" in await page.locator("#evidence-content").text_content()
        assert await page.locator("#evidence-content > pre").count() == 0
        assert "route remains healthy" in await page.locator("#evidence-content").text_content()
        assert "console warning" in await page.locator(".warning-summary").text_content()
        assert await page.locator("#result-list .outcome-badge").text_content() == "PASS WITH WARNINGS (1)"
        await page.locator("#evidence-close").click()
        await page.evaluate("""() => {
          lastReport.results[0].load_ms = 5820;
          lastReport.results[0].warning_reasons = [{code:'SLOW_ROUTE',description:'Slow route: 5.82s > configured 5.0s threshold',severity:'WARNING',affected_component:'ROUTE_PERFORMANCE',threshold:{value:5000,unit:'ms'},evidence:{application_load_ms:5820,validator_overhead_ms:6000}}];
          renderRows();
        }""")
        assert "5.82s > configured 5.0s threshold" in await page.locator(".warning-count").get_attribute("title")
        await page.locator(".warning-count").click()
        assert "Slow route: 5.82s > configured 5.0s threshold" in await page.locator("#evidence-content").text_content()
        assert "Configured threshold" in await page.locator("#evidence-content").text_content()
        await page.locator("#evidence-panel").screenshot(path=f"{screenshot_base}-warnings{screenshot_extension or '.png'}")
        await page.locator("#evidence-close").click()
        await page.evaluate("lastReport.results[0].load_ms = 125; lastReport.results[0].warning_reasons = [{code:'CONSOLE_WARNING',description:'Optional component emitted a warning.',severity:'WARNING',affected_component:'CONSOLE'}]; renderRows()")
        await page.locator("#scan-diagnostics > summary").click()
        assert "5000" in await page.locator("#scan-diagnostics-content").text_content()
        assert "authentication_ms" in await page.locator("#scan-diagnostics-content").text_content()
        await page.locator("#scan-diagnostics > summary").click()
        assert not await page.locator("#resource-details").get_attribute("open")
        assert await page.locator("#resource-summary .resource-card").count() == 7
        assert "3 unique resources; 3 observed calls" in await page.locator("#resource-scope").text_content()
        assert "4 route-attributed calls" in await page.locator("#resource-scope").text_content()
        assert await page.evaluate("""() => {
          lastReport.resource_details.push({type:'FONT',host:'cdn.example.net',path:'/small.woff',size_categories:[]});
          renderResourceSummary();
          const count = document.querySelectorAll('#resource-summary .resource-card strong')[5].textContent;
          lastReport.resource_details.pop(); renderResourceSummary();
          return count;
        }""") == "0"
        await page.locator("#resource-details > summary").click()
        assert await page.locator("#resource-list tr").count() == 3
        await page.locator("#resource-type-filter").select_option("image")
        assert await page.locator("#resource-list tr").count() == 2
        assert "N/A" in await page.locator("#resource-list").text_content()
        await page.locator("#resource-large-only").check()
        assert await page.locator("#resource-list tr").count() == 1
        await page.locator("#resource-large-only").uncheck()
        await page.locator("#resource-type-filter").select_option("failed")
        assert await page.locator("#resource-list tr").count() == 1
        assert "503" in await page.locator("#resource-list").text_content()
        await page.locator("#resource-type-filter").select_option("all")
        await page.locator("#resource-search").fill("hero")
        assert await page.locator("#resource-list tr").count() == 1
        await page.locator("#resource-search").fill("")
        await page.locator("#resource-route-filter").select_option("/health")
        assert await page.locator("#resource-list tr").count() == 3
        await page.locator("#resource-status-filter").select_option("5")
        assert await page.locator("#resource-list tr").count() == 1
        assert "503" in await page.locator("#resource-list").text_content()
        await page.locator("#resource-status-filter").select_option("all")
        await page.locator("#resource-failed-only").check()
        assert await page.locator("#resource-list tr").count() == 1
        await page.locator("#resource-failed-only").uncheck()
        await page.locator('[data-resource-sort="duration_ms"]').click()
        assert "/app.js" in await page.locator("#resource-list tr").first.text_content()
        await page.locator("#resource-columns > summary").click()
        assert await page.locator("#resource-columns input[type=checkbox]").count() == 11
        await page.locator('[data-column-kind="resource"][data-column-key="host"]').uncheck()
        assert not await page.locator('[data-resource-sort="host"]').is_visible()
        await page.locator('#resource-columns [data-column-action="reset"]').click()
        assert await page.locator('[data-resource-sort="host"]').is_visible()
        await page.locator("#resource-columns > summary").click()
        await page.locator("#resource-details > summary").click()
        assert await page.locator("#security-list .recommendation").count() == 1
        calls_sort = page.locator('[data-api-sort="calls"]')
        assert await calls_sort.count() == 1
        await calls_sort.click()
        assert await page.locator('[data-api-sort="calls"]').evaluate(
            "element => element.closest('th').getAttribute('aria-sort')"
        ) == "ascending"
        await calls_sort.click()
        assert await page.locator('[data-api-sort="calls"]').evaluate(
            "element => element.closest('th').getAttribute('aria-sort')"
        ) == "descending"
        assert await page.locator("#api-list tr td:nth-child(4)").first.text_content() == "10"
        blocked_sort = page.get_by_role("button", name="Blocked", exact=True)
        assert await blocked_sort.count() == 1
        await blocked_sort.click()
        assert await page.locator('[data-api-sort="blocked_count"]').evaluate(
            "element => element.closest('th').getAttribute('aria-sort')"
        ) == "ascending"
        route_scroller = page.locator('[data-scroll-for="route-table-wrap"]')
        # Compact tables may fit a desktop viewport. Synchronized scrolling is
        # required only when selected columns genuinely overflow.
        await page.set_viewport_size({"width": 768, "height": 1024})
        await page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        await route_scroller.wait_for(state="visible")
        assert await route_scroller.is_visible()
        await route_scroller.evaluate("element => { element.scrollLeft = 120; element.dispatchEvent(new Event('scroll')); }")
        assert await page.locator("#route-table-wrap").evaluate("element => element.scrollLeft") == 120
        await route_scroller.evaluate("element => { element.scrollLeft = 0; element.dispatchEvent(new Event('scroll')); }")
        api_scroller = page.locator('[data-scroll-for="api-table-wrap"]')
        await api_scroller.wait_for(state="visible")
        await api_scroller.evaluate("element => { element.scrollLeft = 120; element.dispatchEvent(new Event('scroll')); }")
        assert await page.locator("#api-table-wrap").evaluate("element => element.scrollLeft") == 120
        await api_scroller.evaluate("element => { element.scrollLeft = 0; element.dispatchEvent(new Event('scroll')); }")
        await page.set_viewport_size({"width": 1440, "height": 1100})
        await page.get_by_role("button", name="Show Discovered routes evidence").click()
        assert await page.locator("#route-results-panel").is_visible()
        assert await page.locator("#result-list .route-row").count() == 1
        assert not await page.locator(".raw-report").get_attribute("open")
        main_width = await page.locator("main").evaluate("element => element.getBoundingClientRect().width")
        assert main_width > 1300
        gateway_message = await page.evaluate("""
          async () => {
            const original = window.fetch;
            window.fetch = async () => new Response('<html><body>Gateway Timeout</body></html>', {
              status: 504, statusText: 'Gateway Timeout', headers: {'content-type':'text/html'}
            });
            try { await requestJson('/test', {}, 'Scan request'); }
            catch (error) { return error.message; }
            finally { window.fetch = original; }
          }
        """)
        assert "HTTP 504" in gateway_message
        assert "Unexpected token" not in gateway_message
        await page.screenshot(path=screenshot, full_page=True)
        # Exercise the actual form-to-API contract without contacting a target.
        # The fixture intercepts only this local validator's scan endpoints.
        submitted = []

        async def capture_scan(route):
            submitted.append(route.request.post_data_json)
            await route.fulfill(status=202, content_type="application/json", body=json.dumps({"scan_id": "ui-policy"}))

        async def completed_status(route):
            await route.fulfill(status=200, content_type="application/json", body=json.dumps({"state": "COMPLETED", "validated": 1, "discovered": 1, "healthy": 1, "failed": 0, "warnings": 1}))

        async def fixture_report(route):
            await route.fulfill(status=200, content_type="application/json", body=json.dumps({**saved_report, "scan_id": "ui-policy", "run_id": "ui-policy"}))

        await page.route("**/api/scans", capture_scan)
        await page.route("**/api/scans/ui-policy", completed_status)
        await page.route("**/api/scans/ui-policy/report", fixture_report)
        await page.locator("#auth-mode").select_option("none")
        await page.locator("#target").fill("portal.example.com")
        await page.locator("#start-urls").fill(" /help \n\nhttps://portal.example.com/reports?id=1,2 ")
        await page.locator("#include-sitemap").check()
        await page.locator("#read-post-settings > summary").click()
        await page.locator("#add-read-post").click()
        await page.locator(".operation-host").fill("api.example.net")
        await page.locator(".operation-path").fill("/v1/query")
        await page.locator("#min-observation").evaluate("element => { element.closest('details').open = true; }")
        await page.locator("#large-js-threshold").evaluate("element => { element.closest('details').open = true; }")
        await page.locator("#min-observation").fill("100")
        await page.locator("#network-quiet").fill("150")
        await page.locator("#large-js-threshold").fill("1536")
        await page.locator("#large-css-font-threshold").fill("768")
        await page.locator("#slow-threshold").fill("7250")
        await page.locator("#scan-timing-settings").evaluate("element => { element.open = true; }")
        await concurrency.fill("1")
        await page.locator("#authentication-hosts").fill("LOGIN.EXAMPLE.NET., identity.example.org login.example.net")
        assert "2 authentication hosts submitted manually" in await page.locator("#authentication-configuration-note").inner_text()
        await page.locator("#readiness-event").fill("portal:ready")
        await page.locator("#run-button").click()
        await page.wait_for_function("() => !document.getElementById('run-button').disabled && document.getElementById('progress').hidden")
        assert len(submitted) == 1
        assert submitted[0]["include_sitemap"] is True
        assert submitted[0]["start_urls"] == ["/help", "https://portal.example.com/reports?id=1,2"]
        assert submitted[0]["query_parameter_policy"] == "preserve"
        await page.locator("#start-urls").fill("")
        await page.locator("#include-sitemap").uncheck()
        assert submitted[0]["approved_read_post_operations"] == [
            {"method": "POST", "host": "api.example.net", "path": "/v1/query"},
        ]
        assert submitted[0]["allow_mutations"] is False
        assert submitted[0]["large_resource_threshold_bytes"] == 1048576
        assert submitted[0]["large_image_threshold_bytes"] == 524288
        assert submitted[0]["large_js_threshold_bytes"] == 1572864
        assert submitted[0]["large_css_font_threshold_bytes"] == 786432
        assert submitted[0]["min_observation_ms"] == 100
        assert submitted[0]["network_quiet_ms"] == 150
        assert submitted[0]["slow_page_threshold_ms"] == 7250
        assert submitted[0]["concurrency_limit"] == 1
        assert submitted[0]["authentication_hosts"] == ["login.example.net", "identity.example.org"]
        assert submitted[0]["readiness_event"] == "portal:ready"
        await page.locator("#authentication-hosts").fill("")
        await page.locator("#readiness-event").fill("")
        await concurrency.fill("")
        await page.locator("#scan-timing-settings").evaluate("element => { element.open = false; }")
        await page.unroute("**/api/scans", capture_scan)
        await page.unroute("**/api/scans/ui-policy", completed_status)
        await page.unroute("**/api/scans/ui-policy/report", fixture_report)
        await page.locator(".remove-operation").click()
        await page.locator("#read-post-settings > summary").click()
        await check_page_outcomes(page, saved_report)
        await check_scan_isolation(page, saved_report)
        for inventory_size in (100, 500, 1000):
            large_inventory = await page.evaluate("""
          (inventorySize) => {
            lastReport.api_inventory = Array.from({length:inventorySize}, (_, index) => ({
              method:index % 2 ? 'GET' : 'POST', host:'api.example.net', endpoint:`/items/${index}`,
              calls:index + 1, status_2xx:index + 1, status_3xx:0, status_4xx:0, status_5xx:0,
              network_failures:0, route_count:1, allowed_calls:index + 1, blocked_count:0,
              average_duration_ms:index % 37, worst_duration_ms:index % 53, health:'HEALTHY',
              observation_outcome:'HEALTHY', routes_using_endpoint:['/health']
            }));
            updateApiMethodFilter(lastReport.api_inventory);
            updateApiRouteFilter(lastReport.api_inventory);
            const started = performance.now();
            renderApiInventory();
            return {milliseconds:performance.now() - started, rows:document.querySelectorAll('#api-list tr').length};
          }
        """, inventory_size)
            assert large_inventory["rows"] == 50
            assert large_inventory["milliseconds"] < 3000
            assert f"of {inventory_size}" in await page.locator("#api-page-status").inner_text()
            first_endpoint = await page.locator("#api-list .api-endpoint").first.inner_text()
            await page.locator("#api-page-next").click()
            assert "Page 2" in await page.locator("#api-page-status").inner_text()
            assert first_endpoint != await page.locator("#api-list .api-endpoint").first.inner_text()
            await page.locator("#api-page-prev").click()
            assert first_endpoint == await page.locator("#api-list .api-endpoint").first.inner_text()
            print(f"UI_TABLE_PERFORMANCE rows={inventory_size} render_ms={large_inventory['milliseconds']:.2f}")
        route_coverage = await page.evaluate("""() => {
          const first = lastReport.results[0];
          lastReport.results = Array.from({length:44}, (_, index) => ({...first,
            route_name:`Route ${index}`,display_path:`/route/${index}`,
            classification:index === 43 ? 'FAIL' : index < 33 ? 'PASS_WITH_WARNINGS' : 'PASS',
            warning_findings:index < 33 ? 1 : 0,
            warning_reasons:index < 33 ? first.warning_reasons : []
          }));
          renderRows();
          return {rows:document.querySelectorAll('#result-list .route-row').length,
            warnings:document.querySelectorAll('#result-list .warning-count').length};
        }""")
        assert route_coverage == {"rows": 44, "warnings": 33}
        assert await page.locator("#route-table-wrap").evaluate("""element => {
          element.scrollTop = 300;
          const header = element.querySelector('th').getBoundingClientRect();
          const frame = element.getBoundingClientRect();
          return element.scrollTop > 0 && Math.abs(header.top - frame.top) < 3;
        }""")
        await page.locator("#route-table-wrap").evaluate("element => { element.scrollTop = 0; }")
        await page.locator("#route-results-fullscreen").click()
        await page.locator("#result-list .route-inspect").first.click()
        assert await page.locator("#route-inspector-dialog").evaluate("element => element.open && element.matches(':modal')")
        await page.keyboard.press("Escape")
        assert await page.locator("#route-results-dialog").evaluate("element => element.open")
        await page.keyboard.press("Escape")
        assert not await page.locator("#route-results-dialog").evaluate("element => element.open")
        await page.evaluate("""() => {
          window.paginationRoutes = lastReport.results;
          const first = lastReport.results[0];
          lastReport.results = Array.from({length:52}, (_, index) => ({...first,
            route_name:`Pagination route ${index}`,display_path:`/pagination/${index}`,
            classification:'PASS',warning_findings:0,warning_reasons:[]}));
          renderRows();
        }""")
        first_route_page = await page.locator("#result-list .route-name-cell strong").all_text_contents()
        assert len(first_route_page) == 50
        assert "of 52" in await page.locator("#route-page-status").inner_text()
        await page.locator("#route-page-next").click()
        second_route_page = await page.locator("#result-list .route-name-cell strong").all_text_contents()
        assert len(second_route_page) == 2
        assert "Page 2" in await page.locator("#route-page-status").inner_text()
        assert not set(first_route_page) & set(second_route_page)
        assert len(set(first_route_page + second_route_page)) == 52
        await page.locator("#route-page-prev").click()
        assert await page.locator("#result-list .route-name-cell strong").all_text_contents() == first_route_page
        await page.evaluate("lastReport.results = window.paginationRoutes; delete window.paginationRoutes; renderRows()")
        assert await page.locator("#result-list .route-row").count() == 44
        await page.locator("#api-method-filter").select_option("GET")
        await page.locator("#api-status-filter").select_option("FAILED")
        await page.locator("#api-search").fill("previous-scan-filter")
        await page.locator("#result-search").fill("previous-route-filter")
        await page.locator("#resource-details").evaluate("element => { element.open = true; }")
        await page.locator("#resource-search").fill("previous-resource-filter")
        await page.locator("#resource-failed-only").check()
        await page.locator("#resource-large-only").check()
        await page.evaluate("renderReport(lastReport)")
        assert await page.locator("#api-method-filter").input_value() == "all"
        assert await page.locator("#api-status-filter").input_value() == "all"
        assert await page.locator("#api-search").input_value() == ""
        assert await page.locator("#result-search").input_value() == ""
        assert await page.locator("#resource-search").input_value() == ""
        assert not await page.locator("#resource-failed-only").is_checked()
        assert not await page.locator("#resource-large-only").is_checked()
        assert await page.locator("#api-list .api-endpoint").count() == 50
        await page.evaluate("""() => {
          window.originalResourceDetails = lastReport.resource_details;
          lastReport.resource_details = ['route-a','route-b'].flatMap(route =>
            Array.from({length:100}, (_, index) => ({route,url:`https://assets.example.net/${index}`,path:`/${index}`,type:'image',status:200})));
          renderResourceSummary();
        }""")
        await page.locator("#resource-route-filter").select_option("route-a")
        await page.locator("#resource-page-next").click()
        assert "Page 2" in await page.locator("#resource-page-status").inner_text()
        await page.locator("#resource-route-filter").select_option("route-b")
        assert "Page 1" in await page.locator("#resource-page-status").inner_text()
        await page.evaluate("lastReport.resource_details = window.originalResourceDetails; renderReport(lastReport)")
        for viewport in (
            {"width": 1920, "height": 1080},
            {"width": 1366, "height": 768},
            {"width": 768, "height": 1024},
            {"width": 390, "height": 844},
        ):
            await page.set_viewport_size(viewport)
            assert await page.get_by_role("button", name="Run validation →").is_visible()
            await page.locator("#route-results-fullscreen").click()
            assert await route_panel.evaluate("element => element.getBoundingClientRect().width <= window.innerWidth")
            assert await page.locator("#route-table-wrap").evaluate("element => element.clientHeight > 100")
            await page.keyboard.press("Escape")
            await page.locator("#result-list .route-inspect").first.click()
            assert await page.locator("#route-inspector").is_visible()
            await page.locator("#route-inspector-fullscreen").click()
            assert await page.locator("#route-inspector").evaluate(
                "element => element.getBoundingClientRect().width <= window.innerWidth"
            )
            await page.keyboard.press("Escape")
            assert not await page.locator("#route-inspector").is_visible()
            await page.locator("#resource-details").evaluate("element => { element.open = true; }")
            await page.locator("#read-post-settings > summary").click()
            await page.locator("#add-read-post").click()
            await page.locator(".operation-host").fill("api.example.net")
            await page.locator(".operation-path").fill("/v1/query")
            page_overflow = await page.evaluate(
                "document.documentElement.scrollWidth - document.documentElement.clientWidth"
            )
            overflow_elements = await page.locator("body *").evaluate_all(
                """elements => elements
                  .map(element => ({
                    tag: element.tagName,
                    id: element.id,
                    className: String(element.className || ''),
                    parentClassName: String(element.parentElement?.className || ''),
                    text: String(element.textContent || '').trim().slice(0, 80),
                    right: element.getBoundingClientRect().right,
                    width: element.getBoundingClientRect().width,
                  }))
                  .filter(item => item.right > document.documentElement.clientWidth + 1)
                  .slice(0, 10)"""
            )
            assert page_overflow <= 1, {
                "viewport": viewport,
                "page_overflow": page_overflow,
                "overflow_elements": overflow_elements,
            }
            await page.locator(".remove-operation").click()
            await page.locator("#read-post-settings > summary").click()
        actionable_errors = [
            error for error in console_errors
            if "Cross-Origin-Opener-Policy header has been ignored" not in error
        ]
        assert not actionable_errors, actionable_errors
        assert profile_host_requests == []
        print("UI_SMOKE_PASSED: strict failed-auth zero-route/API rendering and immediate old-result clearing, stale create/status/report/cancel generation isolation and mismatched report rejection, manual approvals preserved across actual profile switches without host-metadata requests, effective/manual/operator approval counts and older-report compatibility, phase controls, traffic roles/lifecycle, definitive HTTP/network/resource failure table with timestamps and blocked/incomplete exclusion, POST form contract/counters, actual scan duration, blocked methods, columns/persistence, density, warnings, pointer/keyboard panel resizing and session persistence, expandable/fullscreen sanitized diagnostic copy/export, long diagnostics, independent scrolling/sticky headers/keyboard focus, resource filters, synchronized scrolling, 44 routes, 52 paginated routes, 1000 paginated API records, mobile layouts, strict CSP")
        await browser.close()


if __name__ == "__main__":
    asyncio.run(main())
