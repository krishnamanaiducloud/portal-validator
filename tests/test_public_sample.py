"""No external network is used by these tests."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


spec = importlib.util.spec_from_file_location("public_sample", Path(__file__).with_name("public_sample.py"))
public_sample = importlib.util.module_from_spec(spec)
spec.loader.exec_module(public_sample)


def response(body, status=200, classification="SUCCESS", complete=True):
    return SimpleNamespace(body=body.encode(), status=status, classification=classification, complete=complete)


@pytest.mark.parametrize("policy", [
    "User-Agent: *\nDisallow: /", "User-agent: *\nDisallow: /*$", "User-agent: *\nDisallow: /$",
    "User-agent: portal-validator\nDisallow: /", "User-agent: *\nCrawl-delay: 60",
    "User-Agent: Bingbot\nDisallow: /admin\nUser-agent: *\nDisallow: /*",
    "User-agent: *\nAllow: /open\nUser-agent: *\nDisallow: /", "<html>Access denied</html>",
])
def test_no_request_on_root_exclusion(policy):
    assert public_sample.root_policy(response(policy))[1] is None


@pytest.mark.parametrize("code", [301, 302, 401, 403, 429, 500, 503])
def test_no_request_when_policy_not_available(code):
    assert public_sample.root_policy(response("", status=code))[1] is None


def test_partial_policy_and_challenge_never_grant_eligibility():
    assert public_sample.root_policy(response("User-agent: *", complete=False))[1] is None
    assert public_sample.root_policy(response("User-agent: *", classification="CHALLENGE_REQUIRED"))[1] is None
    assert public_sample.root_policy(response("User-agent: *\nDisallow: /private\nCrawl-delay: 3")) == ("allowed", 3)
    assert public_sample.root_policy(response("", status=404)) == ("absent_404", 2)


@pytest.mark.asyncio
async def test_strict_public_sample_returns_only_signals(monkeypatch):
    calls = []

    async def resolve(host, private):
        assert host == "test.example" and private is False
        return ["192.0.2.1"]

    async def get(endpoint, address, deadline):
        calls.append(endpoint.path)
        if endpoint.path == "/robots.txt":
            return response("User-agent: *\nDisallow: /private")
        return response("<title>Example site</title><p>never-export</p>")

    async def sleep(delay):
        assert delay >= 2

    monkeypatch.setattr(public_sample, "resolve_and_validate", resolve)
    monkeypatch.setattr(public_sample, "_get", get)
    monkeypatch.setattr(public_sample.asyncio, "sleep", sleep)
    result = await public_sample.check(("test.example", "education", "example"))
    assert calls == ["/robots.txt", "/"]
    assert result["title"] == "MATCH" and result["health"] == "UNKNOWN"
    assert "never-export" not in str(result)


def test_challenge_is_not_a_title_match():
    body = "<title>Example</title>"
    assert public_sample.title_signal(response(body, classification="CHALLENGE_REQUIRED"), "Example") == "UNTESTED"
    assert public_sample.title_signal(response("<title>Example Login</title>"), "Example") == "INCONCLUSIVE"
