"""Run a local Playwright journey. No remote control or session export."""
from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import sys
import time
from typing import Literal
from urllib.parse import urljoin, urlsplit

from playwright.async_api import Error as PlaywrightError, TimeoutError as BrowserTimeout, async_playwright
from pydantic import BaseModel, Field, SecretStr, model_validator

from app.assertions import AssertionList, AssertionObserver
from app.browser_engines import (
    BROWSER_PRODUCTS, BrowserProduct, discover_browsers, engine_for_product, launch_browser,
)
from app.egress import BrowserEgress
from app.health import application_shell_ready, capture_render_health, wait_for_render_settle
from app.journey_policy import ERROR_RESPONSES, RESTRICTED, JourneyNetwork, check_control, safe_url
from app.monitoring import load_monitoring_profile
from app.navigation import authentication_endpoint_signal, origin_for_url
from app.security import DestinationError, resolve_and_validate


class Step(BaseModel):
    model_config = {"extra": "forbid", "frozen": True, "strict": True, "hide_input_in_errors": True}
    action: Literal["goto", "login", "click", "fill", "scroll", "wait_for", "links"]
    path: str | None = Field(None, min_length=1, max_length=2048)
    selector: str | None = Field(None, min_length=1, max_length=512, repr=False)
    value: SecretStr | None = Field(None, max_length=512)
    pixels: int | None = Field(None, ge=-4000, le=4000)

    @model_validator(mode="after")
    def check_arguments(self):
        required = {
            "goto": {"path"}, "click": {"selector"}, "fill": {"selector", "value"},
            "login": {"selector"}, "scroll": {"pixels"}, "wait_for": {"selector"}, "links": set(),
        }
        given = {key for key in ("path", "selector", "value", "pixels") if getattr(self, key) is not None}
        if given != required[self.action] or self.pixels == 0:
            raise ValueError("Invalid arguments for journey step")
        if self.path and (not self.path.startswith("/") or self.path.startswith("//") or "\\" in self.path):
            raise ValueError("Use an origin-relative path")
        return self


class Journey(BaseModel):
    model_config = {"extra": "forbid", "frozen": True, "strict": True, "hide_input_in_errors": True}
    target: str = Field(min_length=1, max_length=4096, repr=False)
    browser: BrowserProduct | Literal["edge"] = "chromium"
    headed: bool = True
    browser_fallback: bool = False
    steps: list[Step] = Field(default_factory=list, max_length=50, repr=False)
    assertions: AssertionList = Field(default_factory=list, repr=False)
    monitoring_profile: str | None = Field(None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    resource_origins: list[str] = Field(default_factory=list, max_length=20)
    login_endpoints: list[str] = Field(default_factory=list, max_length=10, repr=False)
    allow_private_networks: bool = False
    max_requests: int = Field(300, ge=1, le=2000)
    max_redirects: int = Field(10, ge=0, le=30)
    max_links: int = Field(10, ge=1, le=50)
    min_request_interval_ms: int = Field(80, ge=10, le=5000)
    step_timeout_ms: int = Field(15000, ge=1000, le=60000)
    login_timeout_ms: int = Field(90000, ge=1000, le=300000)
    total_timeout_ms: int = Field(180000, ge=1000, le=900000)

    @model_validator(mode="after")
    def validate_scope(self):
        origin = safe_url(self.target)
        for step in self.steps:
            if step.path and safe_url(urljoin(self.target, step.path)) != origin:
                raise ValueError("Navigation outside the target origin")
        for url in self.resource_origins:
            safe_url(url)
            if urlsplit(url).path not in {"", "/"} or "?" in url or "#" in url:
                raise ValueError("Resource origins cannot contain paths, queries or fragments")
        for url in self.login_endpoints:
            if (safe_url(url)[0] != "https" or not authentication_endpoint_signal(url)
                    or "?" in url or "#" in url or "%" in url or ".." in urlsplit(url).path.split("/")):
                raise ValueError("Require an exact HTTPS authentication endpoint")
        login_steps = sum(step.action == "login" for step in self.steps)
        if login_steps and not self.headed:
            raise ValueError("Assisted sign-in requires a headed browser")
        if login_steps > 1 or self.login_endpoints and not login_steps or login_steps and origin[0] != "https":
            raise ValueError("Only one assisted HTTPS login is allowed")
        return self


# Return numbers and booleans only. In particular, never collect form values,
# page text, accessibility names, console messages, URLs, headers or screenshots.
PAGE_CHECKS = """() => {
    const visible = e => !!e.getClientRects().length && getComputedStyle(e).visibility !== "hidden";
    const all = s => [...document.querySelectorAll(s)].filter(visible);
    const named = e => !!(e.getAttribute('aria-label')?.trim() || e.innerText?.trim() ||
        e.title?.trim() || [...(e.labels || [])].some(l=>l.innerText?.trim()) ||
        (e.getAttribute('aria-labelledby')||'').split(/\\s+/).some(id=>id && document.getElementById(id)?.textContent?.trim()));
    const nav = performance.getEntriesByType("navigation")[0];
    const value = n => n > 0 && Number.isFinite(n) ? Math.round(n) : null;
    return {
        sign_in: all('input[type=password],input[autocomplete=one-time-code]').length > 0,
        links_detected: document.links.length,
        accessibility: {
            missing_language: !document.documentElement.lang.trim(),
            missing_title: !document.title.trim(),
            images_without_alt: all("img:not([alt])").length,
            unnamed_controls: all("button, [role=button], input:not([type=hidden]), select, textarea")
                .filter(e=>!named(e)).length,
            unnamed_links: all("a[href]").filter(e=>!named(e) && !e.querySelector("img[alt]")).length
        },
        performance_ms: {
            dom_content_loaded: value(nav?.domContentLoadedEventEnd),
            load: value(nav?.loadEventEnd), ttfb: value(nav?.responseStart),
            first_contentful_paint: value(performance.getEntriesByName("first-contentful-paint")[0]?.startTime)
        }
    };
}"""


class Limited(Exception):
    def __init__(self, outcome, reason):
        self.outcome, self.reason = outcome, reason


async def _act(step, page, net, *, allow_login):
    if step.action == "goto":
        target = urljoin(net.config.target, step.path)
        await net.goto(target)
    elif step.action == "login":
        if not allow_login:
            raise Limited("NOT_TESTED", "LOGIN_NOT_AUTHORIZED")
        print("Complete sign-in in the opened browser. The validator waits for the configured success marker.",
              file=sys.stderr, flush=True)
        net.login = True
        try:
            await page.locator("css=" + step.selector).wait_for(state="visible", timeout=net.config.login_timeout_ms)
            if origin_for_url(page.url) != net.origin:
                raise Limited("RESTRICTED", "LOGIN_NOT_CONFIRMED")
        finally:
            net.login = False
    elif step.action == "wait_for":
        await page.locator("css=" + step.selector).wait_for(state="visible")
    elif step.action in {"fill", "click"}:
        locator = page.locator("css=" + step.selector)
        await locator.wait_for(state="visible")
        handle = await locator.element_handle()
        try:
            await check_control(handle, fill=step.action == "fill", origin=net.origin)
            if step.action == "click":
                await handle.click()
            else:
                await handle.fill(step.value.get_secret_value())
        finally:
            await handle.dispose()
    elif step.action == "scroll":
        await page.mouse.wheel(0, step.pixels)
    elif step.action == "links":
        return await net.links()


def _check_document(page, net, row):
    if net.blocked_navigation:
        raise Limited("NOT_TESTED", net.blocked_navigation)
    if not net.document:
        raise Limited("NOT_TESTED", "NO_DOCUMENT_RESPONSE")
    row.update(net.document)
    category = net.document["classification"]
    if category in RESTRICTED:
        raise Limited("RESTRICTED", category)
    if category in ERROR_RESPONSES:
        raise Limited("FAIL", category)
    if category != "SUCCESS" or origin_for_url(page.url) != net.origin:
        raise Limited("NOT_TESTED", "NO_IN_SCOPE_DOCUMENT")


async def _check_page(page, net, row, *, awaiting_login, deadline):
    _check_document(page, net, row)
    # Let CSS and deferred scripts finish before measuring layout. A slow
    # optional asset never gets the whole action budget.
    try:
        await page.wait_for_load_state("load", timeout=450)
    except BrowserTimeout:
        pass
    initial = await capture_render_health(page)
    if initial["challenge_indicators"]:
        raise Limited("RESTRICTED", "CHALLENGE_REQUIRED")
    readiness = net.profile.readiness_selector if net.profile and not awaiting_login else None
    rendered = await wait_for_render_settle(
        page, settle_ms=100, minimum_observation_ms=180, network_quiet_ms=100,
        maximum_ms=max(1, int((deadline - time.perf_counter()) * 1000) - 100),
        blank_page_grace_ms=1200, readiness_selector=readiness,
    )
    info = await page.evaluate(PAGE_CHECKS)
    # A JavaScript navigation can replace an otherwise successful bootstrap
    # document while deferred scripts or an SSO round-trip are settling.
    _check_document(page, net, row)
    if rendered["challenge_indicators"]:
        raise Limited("RESTRICTED", "CHALLENGE_REQUIRED")
    if info.pop("sign_in"):
        if awaiting_login:
            row["reason"] = "AWAITING_USER_LOGIN"
            return False
        raise Limited("RESTRICTED", "AUTHENTICATION_REQUIRED")
    if rendered["missing_page_heading"]:
        raise Limited("FAIL", "SOFT_404")
    if not application_shell_ready(rendered):
        raise Limited("NOT_TESTED", "READINESS_UNCONFIRMED")
    row.update(info, rendered=True)
    return True


async def _exercise(page, config, net, monitor, rows, deadline, allow_login):
    steps = [None, *config.steps]
    accessible = False
    for index, step in enumerate(steps):
        row = rows[index]
        started = time.perf_counter()
        budget_ms = config.login_timeout_ms if step and step.action == "login" else config.step_timeout_ms
        stop_at = min(deadline, started + budget_ms / 1000)
        try:
            async with asyncio.timeout_at(stop_at):
                if step is None:
                    await net.goto(config.target)
                else:
                    links = await _act(step, page, net, allow_login=allow_login)
                    if links is not None:
                        row["links"] = links
                upcoming = steps[index + 1] if index + 1 < len(steps) else None
                ready = await _check_page(page, net, row, awaiting_login=bool(upcoming and upcoming.action == "login"),
                                          deadline=stop_at)
                if ready:
                    accessible = True
                    await monitor.evaluate_dom(page, ready=True, deadline=stop_at)
                row["outcome"] = "PASS" if ready else "RESTRICTED"
        except Limited as exc:
            row.update(outcome=exc.outcome, reason=exc.reason)
            break
        except DestinationError as exc:
            row.update(outcome="NOT_TESTED", reason=exc.classification)
            break
        except (TimeoutError, BrowserTimeout):
            if row["action"] == "login":
                row.update(outcome="RESTRICTED", reason="LOGIN_NOT_CONFIRMED")
            else:
                row.update(outcome="NOT_TESTED", reason="STEP_TIMEOUT")
            break
        except PlaywrightError:
            row.update(outcome="NOT_TESTED", reason=net.blocked_navigation or "BROWSER_ACTION_UNCONFIRMED")
            break
        finally:
            row["elapsed_ms"] = round((time.perf_counter() - started) * 1000)
    return accessible


def _verdict(rows, assertions, network):
    evidence = [*rows, *assertions, *(link for row in rows for link in row.get("links", []))]
    if any(r["outcome"] == "FAIL" for r in evidence):
        return "FAIL"
    # A user may have successfully completed a requested sign-in after the
    # initial restricted document. Never count that document as a page pass.
    unresolved = [r for r in evidence if r.get("reason") != "AWAITING_USER_LOGIN"]
    if any(r["outcome"] == "RESTRICTED" for r in unresolved):
        return "RESTRICTED"
    categories = network["classifications"]
    if RESTRICTED.intersection(categories.get("api", {})):
        return "RESTRICTED"
    if any(r["outcome"] == "NOT_TESTED" for r in unresolved) or network["pending"]:
        return "INCONCLUSIVE"
    if network["javascript"].get("uncaught") or ERROR_RESPONSES.intersection(categories.get("api", {})):
        return "FAIL"
    if network["blocked"] or network["failed_transfers"]:
        return "INCONCLUSIVE"
    if (network["javascript"] or any(any(row.get("accessibility", {}).values()) for row in rows)
            or (ERROR_RESPONSES | RESTRICTED).intersection(categories.get("resource", {}))):
        return "WARNING"
    return "PASS"


async def run_journey(config: Journey, *, allow_login: bool = False):
    started = time.perf_counter()
    deadline = started + config.total_timeout_ms / 1000
    profile = load_monitoring_profile(config.monitoring_profile, config.target) if config.monitoring_profile else None
    monitor = AssertionObserver(config.assertions, config.target)
    rows = [{"index": i, "action": action, "outcome": "NOT_TESTED"}
            for i, action in enumerate(["open", *(s.action for s in config.steps)])]
    egress = BrowserEgress(resolve_and_validate, config.allow_private_networks, config.step_timeout_ms)
    net = JourneyNetwork(config, egress, profile)
    accessible = False
    reason = None
    product = "msedge" if config.browser == "edge" else config.browser
    engine = engine_for_product(product) or "chromium"
    identity = {}
    try:
        async with asyncio.timeout_at(deadline), egress.serve(), async_playwright() as pw:
            browser = await launch_browser(
                pw, engine, browser_product=product, browser_fallback=config.browser_fallback,
                headless=not config.headed, proxy=egress.proxy, identity=identity, local=True,
            )
            try:
                context = await browser.new_context(service_workers="block", accept_downloads=False,
                                                    ignore_https_errors=False)
                context.set_default_timeout(config.step_timeout_ms)
                page = await context.new_page()
                await net.install(browser, context, page)
                monitor.attach(context)
                try:
                    accessible = await _exercise(page, config, net, monitor, rows, deadline, allow_login)
                finally:
                    await monitor.finish(deadline=deadline)
                network = net.report()
            finally:
                await net.close(browser)
    except TimeoutError:
        reason = "JOURNEY_TIMEOUT"
    except (OSError, PlaywrightError):
        reason = "BROWSER_UNAVAILABLE_OR_CLOSED"
    if reason:
        network = net.report()
    assertions = monitor.results(accessible=accessible)
    outcome = _verdict(rows, assertions, network)
    if reason and outcome not in {"FAIL", "RESTRICTED"}:
        outcome = "INCONCLUSIVE"
    return {
        "mode": "REAL_USER_BROWSER", "browser": config.browser, "headed": config.headed,
        "browser_identity": identity,
        "completed_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "elapsed_ms": round((time.perf_counter() - started) * 1000),
        "outcome": outcome, "reason": reason,
        "coverage": dict(Counter(row["outcome"] for row in rows)),
        "steps": rows, "assertions": assertions, "network": network,
    }


async def _inventory():
    async with async_playwright() as pw:
        return discover_browsers(pw, local=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journey", nargs="?", type=Path)
    parser.add_argument("--list-browsers", action="store_true", help="List local candidates without launching them")
    parser.add_argument("--browser", choices=(*BROWSER_PRODUCTS, "edge"))
    parser.add_argument("--browser-fallback", action="store_true", help="Allow a compatible pre-navigation fallback")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--headless", dest="headed", action="store_false", default=None)
    mode.add_argument("--headed", dest="headed", action="store_true", default=None)
    parser.add_argument("--allow-login", action="store_true", help="Authorize the configured manual sign-in window")
    parser.add_argument("--output", type=Path, help="Write a new report instead of printing JSON")
    args = parser.parse_args()
    try:
        if args.list_browsers:
            print(json.dumps(asyncio.run(_inventory()), indent=2))
            return 0
        if not args.journey:
            parser.error("Supply a journey file or --list-browsers")
        if args.journey.stat().st_size > 256 * 1024:
            raise ValueError
        raw = json.loads(args.journey.read_text(encoding="utf-8"))
        if args.browser:
            raw["browser"] = args.browser
        if args.browser_fallback:
            raw["browser_fallback"] = True
        if args.headed is not None:
            raw["headed"] = args.headed
        result = asyncio.run(run_journey(Journey.model_validate(raw), allow_login=args.allow_login))
        serialized = json.dumps(result, indent=2, allow_nan=False)
        if args.output:
            with os.fdopen(os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
                stream.write(serialized + "\n")
        else:
            print(serialized)
    except (ValueError, OSError, TypeError, KeyError):
        print("Check journey configuration, monitoring profile, and output location.", file=sys.stderr)
        return 3
    return {"PASS": 0, "WARNING": 0, "FAIL": 1}.get(result["outcome"], 2)


if __name__ == "__main__":
    raise SystemExit(main())
