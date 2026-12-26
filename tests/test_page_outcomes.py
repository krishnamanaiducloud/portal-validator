"""Final page verdicts distinguish validated content, coverage gaps and access barriers."""

import json

import pytest

from app.reporting import (
    aggregate_report,
    apply_global_authentication_failure,
    classify_page_result,
    create_authentication_error,
    refresh_route_api_health,
    summarize_page_outcomes,
)


def page(status=200, **settings):
    options = dict(
        url="https://site.example/", status=status, error=None, missing_security_headers=[],
        console_errors=[], failed_resources=[], security_headers_tested=True,
    )
    return classify_page_result(**{**options, **settings})


def test_each_discovered_page_has_one_outcome_and_legacy_counters_are_preserved():
    results = [
        page(), page(console_errors=["A script warned"]), page(404), page(401),
        page(403, authentication_classification="AUTHORIZATION_DENIED"),
        page(None, route_transition_succeeded=True), {**page(), "application_ready": False},
    ]
    summary = aggregate_report(results, routes_discovered=9, routes_skipped=1, termination_reason="MAX_DEPTH_REACHED")
    assert summary["page_outcomes"] == {
        "PASSED": 2, "WARNING": 1, "FAILED": 1, "BLOCKED": 2, "UNVERIFIED": 3, "OUT_OF_SCOPE": 0,
    }
    assert summary["healthy_routes"] == 3 and summary["failed_pages"] == 1
    assert results[1]["passed"] is True and results[1]["page_outcome_reason"] == "CONSOLE_WARNING"
    assert results[5]["page_outcome"] == "PASSED"  # An observed same-document transition needs no new HTTP status.
    assert results[6]["page_outcome_reason"] == "APPLICATION_NOT_READY"
    inventory = [
        *results,
        {"classification": "SKIPPED", "coverage_reason": "SKIPPED_MAX_DEPTH"},
        {"classification": "NOT_TESTED", "coverage_reason": "NOT_TESTED_TIMEOUT"},
        {"classification": "EXTERNAL_DESTINATION_DISCOVERED"},
    ]
    counts = summarize_page_outcomes(inventory)
    assert counts == {**summary["page_outcomes"], "OUT_OF_SCOPE": 1}
    assert sum(counts.values()) == len(inventory)
    assert [row["page_outcome_reason"] for row in inventory[-3:]] == [
        "SKIPPED_MAX_DEPTH", "NOT_TESTED_TIMEOUT", "VALIDATION_SKIPPED_OUT_OF_SCOPE",
    ]


@pytest.mark.parametrize("status", [403, 429, 503])
@pytest.mark.parametrize("evidence", ["url", "render"])
def test_challenge_response_never_claims_a_broken_or_working_application(status, evidence):
    options = (
        {"url": "https://site.example/?captcha_token=private-value"} if evidence == "url"
        else {"render_classification": "CHALLENGE_REQUIRED"}
    )
    row = page(status, **options)
    counts = aggregate_report([row])["page_outcomes"]
    assert row["page_outcome"] == "BLOCKED"
    assert row["page_outcome_reason"] == row["classification"] == "CHALLENGE_REQUIRED"
    assert counts["BLOCKED"] == sum(counts.values()) == 1
    assert not any(finding["blocking"] for finding in row["finding_details"])
    assert "private-value" not in json.dumps(row)


@pytest.mark.parametrize("category,status,outcome", [
    ("HTTP_ERROR", 404, "FAILED"), ("HTTP_ERROR", 500, "FAILED"), ("HTTP_ERROR", 503, "FAILED"),
    ("NETWORK_ERROR", None, "FAILED"), ("TLS_ERROR", None, "FAILED"),
    ("PAGE_RENDER_ERROR", 200, "FAILED"), ("APPLICATION_NOT_READY", 200, "UNVERIFIED"),
    ("AUTHENTICATION_CONFIGURATION_ERROR", None, "UNVERIFIED"),
    ("AUTHENTICATION_REQUIRED", 401, "BLOCKED"), ("ACCESS_RESTRICTED", 403, "BLOCKED"),
    ("CHALLENGE_REQUIRED", 200, "BLOCKED"), ("CHALLENGE_REQUIRED", 503, "BLOCKED"),
])
def test_blocked_or_failed_start_page_survives_without_fabricating_route_results(category, status, outcome):
    report = apply_global_authentication_failure(
        {"target": "https://site.example/?token=private-token", "results": [page()]},
        create_authentication_error(category, http_status=status),
    )
    assert report["start_page"] == {
        "requested_url": "https://site.example/?token=%5BREDACTED%5D",
        "status": status, "page_outcome": outcome, "page_outcome_reason": category,
    }
    assert "private-token" not in json.dumps(report)
    assert report["pages"] == report["summary"]["routes_validated"] == 0
    assert report["route_inventory"] == report["results"] == []
    counts = report["summary"]["page_outcomes"]
    assert counts[outcome] == sum(counts.values()) == 1


def test_bootstrap_challenge_is_recognized_before_sanitizing_the_endpoint():
    error = create_authentication_error(
        "HTTP_ERROR", http_status=503, endpoint="https://site.example/?__cf_chl_tk=private-token",
    )
    assert error["category"] == "CHALLENGE_REQUIRED"
    assert error["endpoint"] == "https://site.example/"


def test_late_required_api_failure_replaces_a_provisional_pass():
    row = page()
    assert summarize_page_outcomes([row])["PASSED"] == 1
    final = refresh_route_api_health(row, [{
        "method": "GET", "url": "https://site.example/api/list", "status": 500, "importance": "REQUIRED",
    }])
    assert aggregate_report([final])["page_outcomes"]["FAILED"] == 1
    assert final["page_outcome_reason"] == "API_SERVER_ERROR"


def test_skipped_resource_warns_but_site_wide_header_advice_does_not_change_the_verdict():
    inherited = page(
        None, route_transition_succeeded=True, security_headers_inherited=True,
        missing_security_headers=["content-security-policy"], include_security_header_findings=False,
    )
    skipped = page(failed_resources=[{
        "url": "https://cdn.example/main.js", "blocked_by_validator": True, "block_reason": "resource_scope",
    }])
    assert inherited["classification"] == skipped["classification"] == "PASS"
    assert summarize_page_outcomes([inherited, skipped]) == {
        "PASSED": 1, "WARNING": 1, "FAILED": 0, "BLOCKED": 0, "UNVERIFIED": 0, "OUT_OF_SCOPE": 0,
    }
    assert inherited["page_outcome"] == "PASSED"
    assert skipped["page_outcome_reason"] == "RESOURCE_SKIPPED"


def test_a_healthy_page_missing_only_security_headers_is_passed():
    row = page(missing_security_headers=["content-security-policy", "referrer-policy"])
    assert row["classification"] == "PASS_WITH_WARNINGS"
    # The advice is still reported on the page.
    assert {reason["code"] for reason in row["warning_reasons"]} == {"SECURITY_RECOMMENDATION"}
    assert summarize_page_outcomes([row])["PASSED"] == 1
    assert (row["page_outcome"], row["page_outcome_reason"]) == ("PASSED", "PASS")


@pytest.mark.parametrize("settings,reason", [
    ({"page_errors": ["boom"], "console_errors": ["Something logged"]}, "PAGE_SCRIPT_ERROR"),
    ({"console_errors": ["Failed to load resource: 404"],
      "failed_resources": [{"url": "https://site.example/a.png", "status": 404}]}, "NON_CRITICAL_RESOURCE_FAILURE"),
    ({"console_errors": ["Something logged"]}, "CONSOLE_WARNING"),
])
def test_a_warning_names_the_page_problem_not_the_header_advice(settings, reason):
    row = page(missing_security_headers=["content-security-policy"], **settings)
    summarize_page_outcomes([row])
    assert (row["page_outcome"], row["page_outcome_reason"]) == ("WARNING", reason)


def test_a_blank_page_that_also_ran_out_of_time_is_reported_as_blank():
    row = {
        **page(), "classification": "TIMEOUT", "validation_status": "FAIL",
        "failure_details": [
            {"type": "NAVIGATION_FAILURE", "message": "Configured maximum time per route exceeded"},
            {"type": "BLANK_PAGE", "message": "The main document loaded but did not render meaningful visible content."},
        ],
    }
    summarize_page_outcomes([row])
    assert (row["page_outcome"], row["page_outcome_reason"]) == ("FAILED", "BLANK_PAGE")


@pytest.mark.parametrize("row,outcome", [
    (page(None, error="net::ERR_NETWORK_CHANGED"), "FAILED"),
    (page(None, authentication_classification="NO_OBSERVABLE_CHANGE"), "UNVERIFIED"),
    (page(None, authentication_classification="POLICY_BLOCKED"), "BLOCKED"),
    ({**page(), "authentication_status": "AUTHENTICATION_BLOCKED"}, "BLOCKED"),
    ({**page(), "validation_status": "NOT_TESTED"}, "UNVERIFIED"),
    ({"classification": "SKIPPED", "coverage_reason": "private-value"}, "UNVERIFIED"),
])
def test_incomplete_evidence_cannot_produce_a_clean_pass(row, outcome):
    assert summarize_page_outcomes([row])[outcome] == 1
    assert "private-value" not in row["page_outcome_reason"]
