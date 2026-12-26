"""Public replay and privacy checks use only local in-memory fixtures."""
import json
from types import SimpleNamespace

import pytest

import public_sample
import universal_public as cohort


def site(host="example.org", status=200, classification="SUCCESS"):
    return dict(host=host, category="education", status=status, classification=classification,
                expected_title_fragment="Example", title="MATCH", policy="allowed")


def test_changed_source_refused_before_network(tmp_path):
    path = tmp_path / "source.jsonl"
    path.write_text(json.dumps(site()) + "\n")
    with pytest.raises(ValueError, match="byte-for-byte"):
        cohort.baseline(path)


def test_replay_never_fabricates_challenge_headers():
    result = cohort.replay(site(status=403, classification="CHALLENGE_REQUIRED"))
    assert result["replay"] == "CHALLENGE_EVIDENCE_UNAVAILABLE"
    assert result["code_only"] == "FORBIDDEN"
    assert cohort.replay(site())["replay"] == "MATCH"


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [403, 429, 401])
async def test_no_probe_for_exclusions_or_prior_restriction(monkeypatch, code):
    async def unexpected(*args, **kwargs):
        pytest.fail("Unexpected network access")

    monkeypatch.setattr(cohort, "check", unexpected)
    blocked = await cohort.probe(site(status=code, classification="CHALLENGE_REQUIRED"))
    assert not blocked["root_attempted"] and blocked["health"] == "UNKNOWN"
    excluded = await cohort.probe(site(host="www.ebay.com"))
    assert excluded["policy"] == "operator_exclusion"


@pytest.mark.asyncio
async def test_live_recheck_skips_absent_policy(monkeypatch):
    calls = []

    async def resolve(host, private):
        assert private is False
        return ["192.0.2.1"]

    async def get(endpoint, address, deadline):
        calls.append(endpoint.path)
        return SimpleNamespace(status=404, classification="NOT_FOUND")

    monkeypatch.setattr(public_sample, "resolve_and_validate", resolve)
    monkeypatch.setattr(public_sample, "_get", get)
    response = await cohort.probe(site())
    assert calls == ["/robots.txt"]
    assert not response["root_attempted"] and response["policy"] == "absent_404"


@pytest.mark.asyncio
async def test_dns_never_releases_ip_or_exception_text(monkeypatch):
    async def success(host, allow_private):
        assert not allow_private
        return ["192.0.2.1"]

    async def failure(host, allow_private):
        raise OSError("hidden details")

    monkeypatch.setattr(cohort, "resolve_and_validate", success)
    resolved = await cohort.dns_check("example.org")
    assert resolved["outcome"] == "RESOLVED" and "192.0.2.1" not in str(resolved)
    monkeypatch.setattr(cohort, "resolve_and_validate", failure)
    error = await cohort.dns_check("example.org")
    assert error["outcome"] == "NO_VERIFIED_ADDRESS" and "hidden" not in str(error)


def test_skips_have_no_status_and_new_challenges_are_not_successes():
    source = [site(), site(host="example.net")]
    results = [dict(site(status=403, classification="CHALLENGE_REQUIRED"), title="UNTESTED",
                    root_attempted=True, health="UNKNOWN", elapsed_ms=20),
               dict(host="example.net", title="UNTESTED", root_attempted=False, health="UNKNOWN")]
    result = cohort.summary(source, results)
    assert result["responses"] == 1 and result["root_response_percent"] == 50
    assert result["status_unchanged"] == 0 and result["application_pages_verified"] == 0
    assert result["changed_observations"][0]["changed"]["status"] == [200, 403]
    with pytest.raises(ValueError, match="in order"):
        cohort.summary(source, results[::-1])
    results[1]["health"] = "HEALTHY"
    with pytest.raises(ValueError, match="application health"):
        cohort.summary(source, results)
