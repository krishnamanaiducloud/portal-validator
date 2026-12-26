"""Run the deployed validator against the isolated WAF. Print only safe evidence."""
import json
import os
import time
from urllib.request import Request, urlopen


BASE = os.environ.get("PORTAL_VALIDATOR_URL", "http://127.0.0.1:18291")


def request(path, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    with urlopen(Request(BASE + path, data=body, headers={"Content-Type": "application/json"}), timeout=10) as response:
        return json.load(response)


def scan(payload):
    job = request("/api/scans", payload)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        state = request(job["status_url"])
        if state["report_ready"]:
            result = request(job["report_url"])
            assert result["scan_id"] == job["scan_id"]
            assert result["scan_status"] == state["state"]
            print(json.dumps({
                "state": state["state"], "checks": result["checks"], "metrics": result["health_metrics"],
                "outcomes": result["summary"]["page_outcomes"],
            }), flush=True)
            return result
        if state["state"] in {"FAILED", "CANCELLED"}:
            raise RuntimeError("No validation report available")
        time.sleep(0.3)
    raise TimeoutError("No terminal job within the fixture budget")


def verify():
    assert request("/healthz")["status"] == "ok"
    payload = {
        "target": "https://portal.test:8443/", "allow_private_networks": True,
        "browser_engine": os.environ.get("BROWSER_ENGINE", "chromium"),
        "max_pages": 5, "max_depth": 2, "total_timeout_ms": 60000,
        "max_navigation_actions": 0, "max_discovery_scrolls": 0,
        "probe_retries": 0, "check_security_headers": False,
    }
    denied = scan({**payload, "start_urls": ["/courses", "/reports"]})
    assert denied["scan_status"] == "PARTIAL"
    assert denied["checks"]["application"]["outcome"] == "NOT_TESTED"
    assert denied["checks"]["browser"]["classification"] == "FORBIDDEN"
    assert denied["health_metrics"]["validation_coverage"]["validated"] == 0
    assert denied["health_metrics"]["validation_coverage"]["known_in_scope"] == 3
    assert denied["results"] == []
    assert denied["summary"]["failed_pages"] == denied["summary"]["healthy_routes"] == 0
    authorized = scan({**payload, "monitoring_profile": "lab"})
    for report in (denied, authorized):
        assert all(report["checks"][key]["outcome"] == "PASS" for key in ("dns", "tcp", "tls", "http"))
        assert report["checks"]["tls"]["verified"] is True
        assert report["checks"]["http"]["status"] == 403  # Anonymous even during a credentialed scan.
        assert "PV_LAB_MONITOR_TOKEN" not in json.dumps(report)
    assert authorized["scan_status"] == "COMPLETED"
    assert authorized["checks"]["health_endpoint"]["outcome"] == "PASS"
    assert authorized["health_metrics"]["application_health"]["status"] == "HEALTHY"
    assert authorized["health_metrics"]["validation_coverage"]["percent"] == 100
    assert {row["requested_url"].split(":8443")[-1] for row in authorized["results"]} == {"/", "/courses", "/reports"}
    assert all(row["status"] == 200 and row["page_outcome"] == "PASSED" and row["application_ready"]
               for row in authorized["results"])
    assert any(row["endpoint"] == "/api/summary" and row["status_2xx"] for row in authorized["api_inventory"])


if __name__ == "__main__":
    verify()
