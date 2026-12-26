"""Response evidence, independent of transport success and page readiness."""
from collections.abc import Mapping
from html.parser import HTMLParser


class _ChallengeFormParser(HTMLParser):
    found = False

    def handle_starttag(self, tag, attrs):
        if tag == "form" and dict(attrs).get("id") == "challenge-form":
            self.found = True


def _challenge_form(sample: str) -> bool:
    if "challenge-form" not in sample or "<form" not in sample:
        return False
    parser = _ChallengeFormParser()
    try:
        parser.feed(sample)
    except (AssertionError, ValueError):
        # A malformed or truncated prefix cannot establish a form by itself.
        pass
    return parser.found


def challenge_header(headers: Mapping[str, str]) -> bool:
    return any(
        key.lower() == "cf-mitigated" and any(v.strip().lower() == "challenge" for v in value.split(","))
        for key, value in headers.items()
    )


def classify_response(status: int, headers: Mapping[str, str], body: str = "") -> str:
    # A CDN, cf-ray, embedded Turnstile widget or a 403 alone is not evidence
    # of an interstitial. Require the explicit header or paired page signals.
    if challenge_header(headers):
        return "CHALLENGE_REQUIRED"
    sample = body[:65536].lower()
    if (
        "/cdn-cgi/challenge-platform/" in sample
        and ("window._cf_chl_opt" in sample or _challenge_form(sample))
    ):
        return "CHALLENGE_REQUIRED"
    if 200 <= status < 300:
        return "SUCCESS"
    if status in {301, 308}:
        return "REDIRECT_PERMANENT"
    if status in {302, 303, 307}:
        return "REDIRECT_TEMPORARY"
    if 400 <= status < 500:
        return {401: "AUTHENTICATION_REQUIRED", 403: "FORBIDDEN",
                404: "NOT_FOUND", 429: "RATE_LIMITED"}.get(status, "CLIENT_ERROR")
    if 500 <= status < 600:
        return "SERVER_ERROR"
    return "NOT_MODIFIED" if status == 304 else "OTHER"
