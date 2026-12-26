"""Additional page sources must obey the same authorization and coverage boundaries."""

import gzip
import json
import time
from urllib.parse import urlsplit

import pytest
from pydantic import ValidationError

from app import sitemap
from app.main import ScanRequest, execute_scan
from test_public_access_scan import public_access_site, require_browser, scan_request


@pytest.fixture
def map_site(public_access_site, monkeypatch):
    origin, handler = public_access_site
    original_get = handler.do_GET
    documents = {
        "/sitemap.xml": b"""<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
            <sitemap><loc>/list.xml.gz</loc></sitemap>
            <sitemap><loc>/list.xml.gz</loc></sitemap>
            <sitemap><loc>/sitemap.xml</loc></sitemap></sitemapindex>""",
        "/list.xml.gz": gzip.compress(f"""<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
            xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
            <url><loc>{origin}/hidden?id=2&amp;token=map-secret</loc>
            <image:image><image:loc>/bogus</image:loc></image:image></url>
            <url><loc>/hidden?id=1</loc></url>
            <url><loc>/hidden?id=2&amp;utm_source=duplicate</loc></url>
            <url><loc>/manual</loc></url>
            <url><loc>/manual.pdf</loc></url>
            <url><loc>/%6cogout</loc></url>
            <url><loc>/items?action=delete</loc></url>
            <url><loc>https://outside.example/page</loc></url>
        </urlset>""".encode()),
    }
    received_headers = {}

    def get(self):
        path = urlsplit(self.path).path
        if path not in documents:
            return original_get(self)
        handler.receipts[("GET", path)] += 1
        received_headers[path] = self.headers
        body = documents[path]
        self.send_response(302 if body == b"redirect" else 200)
        if body == b"redirect":
            self.send_header("Location", origin + "/must-not-crawl")
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    monkeypatch.setattr(handler, "do_GET", get)
    return origin, handler, documents, received_headers


@pytest.mark.asyncio
async def test_sitemap_and_manual_pages_use_the_same_queue_and_preserve_provenance(map_site):
    await require_browser()
    origin, handler, _, headers = map_site
    report = await execute_scan(scan_request(
        origin + "/welcome", include_sitemap=True, max_pages=8,
        start_urls=["manual", "/manual", "/extra?token=start-secret", "/logout"],
        authentication={"mode": "bearer", "token": "fixture-credential"},
    ))
    pages = {row["requested_url"].removeprefix(origin): row for row in report["route_inventory"]}
    assert set(pages) == {"/welcome", "/manual", "/extra", "/hidden?id=1", "/hidden?id=2",
                          "https://outside.example/page"}
    assert pages["https://outside.example/page"]["page_outcome"] == "OUT_OF_SCOPE"
    assert {x["source"] for x in pages["/manual"]["discovery_sources"]} == {"sitemap", "start_url"}
    assert handler.receipts[("GET", "/manual")] == 1
    assert handler.receipts[("GET", "/hidden")] == 2
    assert handler.receipts[("GET", "/sitemap.xml")] == handler.receipts[("GET", "/list.xml.gz")] == 1
    assert not any("Authorization" in value or "Cookie" in value for value in headers.values())
    assert report["sitemap"] == {
        "status": "PROCESSED", "documents_processed": 2, "urls_discovered": 7, "reasons": [],
    }
    assert report["summary"]["page_outcomes"]["PASSED"] == 5
    assert report["summary"]["page_outcomes"]["OUT_OF_SCOPE"] == 1
    assert report["scan_configuration"]["start_url_count"] == 4
    assert "start_urls" not in report["scan_configuration"]
    assert all(secret not in json.dumps(report) for secret in ("map-secret", "start-secret", "fixture-credential"))


@pytest.mark.asyncio
@pytest.mark.parametrize("limits,reason", [
    ({"max_pages": 1}, "NOT_TESTED_MAX_ROUTES"), ({"max_depth": 0}, "SKIPPED_MAX_DEPTH"),
])
async def test_limits_do_not_turn_unvisited_additional_pages_into_passes(map_site, limits, reason):
    await require_browser()
    origin, handler, _, _ = map_site
    report = await execute_scan(scan_request(
        origin + "/welcome", start_urls=["/manual"], include_sitemap=True, **limits,
    ))
    assert report["summary"]["page_outcomes"]["UNVERIFIED"] == 3
    assert all(row["page_outcome_reason"] == reason for row in report["route_inventory"]
               if row["page_outcome"] == "UNVERIFIED")
    assert handler.receipts[("GET", "/hidden")] == handler.receipts[("GET", "/manual")] == 0
    assert report["coverage"]["coverage_grade"] == "PARTIAL"


@pytest.mark.asyncio
@pytest.mark.parametrize("target,settings", [
    ("/denied", {"include_sitemap": True}), ("/welcome", {"include_sitemap": True, "check_links": False}),
])
async def test_no_extra_fetches_before_access_or_with_discovery_off(map_site, target, settings):
    await require_browser()
    origin, handler, _, _ = map_site
    report = await execute_scan(scan_request(origin + target, start_urls=["/manual"], **settings))
    assert handler.receipts[("GET", "/sitemap.xml")] == handler.receipts[("GET", "/manual")] == 0
    assert "sitemap" not in report


@pytest.mark.asyncio
async def test_sitemap_redirect_cannot_escape_scope_or_break_link_discovery(map_site):
    await require_browser()
    origin, handler, documents, _ = map_site
    documents["/sitemap.xml"] = b"redirect"
    report = await execute_scan(scan_request(origin, include_sitemap=True))
    assert report["sitemap"]["status"] == "UNAVAILABLE"
    assert report["sitemap"]["reasons"] == ["HTTP_302"]
    assert handler.receipts[("GET", "/must-not-crawl")] == 0
    assert handler.receipts[("GET", "/reports")] == 1
    assert report["summary"]["coverage_grade"] == "PARTIAL"


@pytest.mark.asyncio
async def test_index_rejects_other_origins_unsafe_paths_and_xml_entities(map_site):
    origin, _, documents, headers = map_site
    documents["/sitemap.xml"] = b"""<sitemapindex>
      <sitemap><loc>https://other.example/pages.xml</loc></sitemap>
      <sitemap><loc>/logout.xml</loc></sitemap>
      <sitemap><loc>/unsafe.xml</loc></sitemap></sitemapindex>"""
    documents["/unsafe.xml"] = b'<!DOCTYPE urlset [<!ENTITY chunk "untrusted">]><urlset/>'

    async def resolve(host):
        assert host == "127.0.0.1"
        return [host]

    urls, info = await sitemap.discover_sitemap(origin, resolve=resolve, deadline=time.perf_counter() + 5)
    assert urls == [] and info["status"] == "PARTIAL"
    assert info["reasons"] == ["INDEX_OUT_OF_SCOPE", "INVALID_XML"]
    assert set(headers) == {"/sitemap.xml", "/unsafe.xml"}


@pytest.mark.parametrize("value", ["javascript:alert(1)", "https://user:key@internal.example/",
                                   "file:///etc/passwd", "http://example.org:22/", " ", "/\npath"])
def test_invalid_additional_pages_are_rejected(value):
    with pytest.raises(ValidationError):
        ScanRequest(target="example.org", start_urls=[value])
