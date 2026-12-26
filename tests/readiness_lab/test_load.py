"""Contract checks for the bounded production-image lab, with no Docker required."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import json

import pytest

import assess
import campaign
from assess import reconcile
from exercise import CASES, check_headline, evaluate, payload
from load import LEVELS, PHASES, check_gap, clean, schedule


def test_virtual_host_inventory_balances_twenty_independent_expectations():
    sites = [payload(index)["target"] for index in range(500)]
    assert len(set(sites)) == 500
    assert all(site.endswith(".synthetic.test:8080/") for site in sites)
    assert Counter(CASES[n % len(CASES)][1] for n in range(500)) == {
        "PASS": 150, "FAIL": 150, "RESTRICTED": 175, "UNKNOWN": 25,
    }


def test_campaign_is_bounded_and_balanced_across_both_phases():
    assert sum(hours for _, hours, _ in PHASES) == 96
    for _, hours, period in PHASES:
        levels = list(schedule(hours, period))
        assert Counter(levels) == {n: 288 for n in LEVELS}
        assert sum(levels) == 26208
        assert len(levels) * period == hours * 3600
    with pytest.raises(ValueError):
        list(schedule(1, 59))


@pytest.mark.parametrize("jump", [(16, 16), (90, 2), (2, 90), (-3, 1)])
def test_suspend_or_clock_adjustment_is_not_credited(jump):
    check_gap((10, 10), (15, 15))
    with pytest.raises(RuntimeError):
        check_gap((10, 10), (10 + jump[0], 10 + jump[1]))


def test_remaining_browser_or_unreaped_child_is_not_clean():
    idle = dict(active=0, waiting=0, browser_children=0, zombies=0, oom_kills=0)
    assert clean(idle)
    for key in idle:
        assert not clean({**idle, key: 1})


def test_denied_page_cannot_gain_credit_in_live_or_terminal_counters():
    denied = {"healthy": 0, "failed": 0, "warnings": 0, "validated": 0}
    report = {"summary": {"page_outcomes": {"BLOCKED": 1}, "healthy_routes": 0, "failed_pages": 0},
              "health_metrics": {"validation_coverage": {
                  "known_in_scope": 1, "validated": 0, "unverified": 0, "blocked": 1}}}
    result = check_headline(7, denied, report, [denied])
    assert result["terminal_match"] and result["progress_match"]
    for key in ("healthy", "failed", "validated"):
        wrong = {**denied, key: 1, "validated": 1}
        assert not check_headline(7, wrong, report, [denied])["terminal_match"]
        assert not check_headline(7, denied, report, [wrong])["progress_match"]
    for key in ("healthy_routes", "failed_pages"):
        changed = {**report, "summary": {**report["summary"], key: 1}}
        assert not check_headline(7, denied, changed, [denied])["terminal_match"]


def test_failure_before_discovery_counts_only_in_page_totals():
    failed = {"healthy": 0, "failed": 1, "warnings": 0, "validated": 1}
    report = {"summary": {"page_outcomes": {"FAILED": 1}, "healthy_routes": 0, "failed_pages": 0},
              "health_metrics": {"validation_coverage": {
                  "known_in_scope": 1, "validated": 1, "unverified": 0, "blocked": 0}}}
    assert check_headline(12, failed, report, [])["terminal_match"]
    report["route_inventory"] = [{"status": 404}]
    assert not check_headline(12, failed, report, [])["terminal_match"]
    report["summary"]["failed_pages"] = 1
    assert check_headline(12, failed, report, [])["terminal_match"]


def test_campaign_rejects_missing_windows_and_incomplete_progress_evidence(tmp_path, monkeypatch):
    phases = (("load", 1, 720), ("stability", 1, 720))
    monkeypatch.setattr(assess, "PHASES", phases)
    plans, batches = {}, []
    for index, (name, hours, period) in enumerate(phases):
        start = datetime(2026, 1, 1, index, tzinfo=timezone.utc)
        plans[name] = dict(started=start.isoformat(), ended=(start + timedelta(hours=1)).isoformat(),
                           elapsed_s=3600, period_s=period, hours=hours, completed=True)
        for i, clients in enumerate(LEVELS):
            batches.append(dict(
                phase=name, clients=clients, scans=clients, elapsed_s=1, median_ms=1, p95_ms=1,
                sampled=1, passed=True, ended=(start + timedelta(seconds=i * period + 1)).isoformat(),
                accuracy=dict(correct=clients, http_correct=clients, headlines_checked=clients,
                              access_leaks=0, progress_mismatches=0, headline_mismatches=0),
                peak=dict(active=1, waiting=0, tasks=40, memory_mib=250, browser_instances=1),
                idle=dict(active=0, waiting=0, zombies=0, browser_children=0, oom_kills=0,
                          service_fds=7, service_rss_mib=100),
            ))
    state = dict(status="PASSED", max_sample_gap_s=1, mode="campaign", batches=len(batches),
                 cases=2 * sum(LEVELS), first_idle={}, phases=plans)
    (tmp_path / "state.json").write_text(json.dumps(state))
    log = tmp_path / "batches.jsonl"
    log.write_text("\n".join(map(json.dumps, batches)))
    assert reconcile(tmp_path)["cases"] == 182
    batches[2]["ended"] = batches[1]["ended"]
    log.write_text("\n".join(map(json.dumps, batches)))
    with pytest.raises(ValueError, match="Out-of-window"):
        reconcile(tmp_path)
    batches[1]["accuracy"]["headlines_checked"] = 0
    log.write_text("\n".join(map(json.dumps, batches)))
    with pytest.raises(ValueError, match="Incomplete campaign"):
        reconcile(tmp_path)


@pytest.mark.parametrize("outcome", ["PASSED", "FAILED", "INTERRUPTED"])
def test_auto_assessment_never_credits_a_partial_run(tmp_path, monkeypatch, outcome):
    verdict = tmp_path / "assessment.json"

    class Workload:
        directory = tmp_path
        state = {"status": "RUNNING", "started": "test"}

        def execute(self):
            assert json.loads(verdict.read_text())["verdict"] == "INCOMPLETE"
            if outcome == "INTERRUPTED":
                raise InterruptedError()
            self.state["status"] = "PASSED"

    def audit(directory):
        assert directory == tmp_path
        if outcome == "FAILED":
            raise ValueError("Missed timing window")
        return {"cases": 52416}

    monkeypatch.setattr(campaign, "reconcile", audit)
    if outcome == "PASSED":
        campaign.run(Workload())
        assert json.loads(verdict.read_text())["report"] == {"cases": 52416}
    else:
        with pytest.raises(InterruptedError if outcome == "INTERRUPTED" else ValueError):
            campaign.run(Workload())
    assert json.loads(verdict.read_text())["verdict"] == outcome


def test_reconciliation_rejects_short_or_duplicated_runs(tmp_path):
    rows, batches = [], []
    for index, clients in enumerate(LEVELS):
        batch = []
        for site in range(index * 100, index * 100 + clients):
            name, expected, status = CASES[site % len(CASES)]
            batch.append(dict(site=site, case=name, expected=expected, actual=expected,
                              expected_http=status, observed_http=status))
        rows.extend(batch)
        batches.append(dict(
            phase="smoke", clients=clients, scans=clients, elapsed_s=1, median_ms=800, p95_ms=900,
            sampled=4, passed=True, accuracy=evaluate(batch),
            peak=dict(active=min(clients, 4), waiting=max(0, clients - 4), tasks=100, memory_mib=500,
                      browser_instances=min(clients, 4)),
            idle=dict(active=0, waiting=0, zombies=0, browser_children=0, oom_kills=0,
                      service_fds=7, service_rss_mib=110),
        ))
    state = dict(status="PASSED", max_sample_gap_s=1, mode="smoke", batches=5,
                 cases=len(rows), first_idle={}, accuracy=evaluate(rows))
    (tmp_path / "state.json").write_text(json.dumps(state))
    (tmp_path / "batches.jsonl").write_text("\n".join(map(json.dumps, batches)))
    results = tmp_path / "observations.jsonl"
    results.write_text("\n".join(map(json.dumps, rows)))
    assert reconcile(tmp_path)["cases"] == 91
    rows[-1] = rows[0]
    results.write_text("\n".join(map(json.dumps, rows)))
    with pytest.raises(ValueError, match="Repeated or missing"):
        reconcile(tmp_path)
    state["status"] = "RUNNING"
    state["updated"] = "2020-01-01T00:00:00+00:00"
    (tmp_path / "state.json").write_text(json.dumps(state))
    with pytest.raises(ValueError, match="Stale"):
        reconcile(tmp_path)
