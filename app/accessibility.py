"""Bounded, advisory checks on rendered documents. No DOM text leaves the browser."""
from __future__ import annotations

import asyncio
import time

from playwright.async_api import Error as PlaywrightError

_FIELDS = {"images_without_alt", "unnamed_links", "unnamed_controls", "examined"}
_FLAGS = {"missing_title", "missing_language", "truncated"}
_SCRIPT = r"""() => {
  const controls = document.querySelectorAll(
      "img, a[href], button, [role=button], input:not([type=hidden]), select, textarea");
  const limit = 1000;
  const counts = {missing_title: !document.title.trim(),
    missing_language: !document.documentElement.lang.trim(), truncated: controls.length > limit,
    images_without_alt: 0, unnamed_links: 0, unnamed_controls: 0, examined: 0};
  const named = e => !!(e.getAttribute("aria-label")?.trim() || e.innerText?.trim() || e.title?.trim()
    || Array.from(e.labels || []).some(l => l.innerText?.trim())
    || e.querySelector("img[alt]:not([alt=''])")
    || (e.getAttribute("aria-labelledby") || "").split(/\s+/).some(
       id => id && document.getElementById(id)?.textContent?.trim())
    || (e.tagName === "INPUT" && ["submit", "reset", "button"].includes(e.type) && e.value?.trim()));
  for (let i = 0; i < Math.min(controls.length, limit); i++) {
    const e = controls[i];
    if (!e.getClientRects().length || getComputedStyle(e).visibility === "hidden"
        || e.closest('[aria-hidden="true"], [inert]')) continue;
    counts.examined++;
    if (e.tagName === "IMG") {
      if (!e.hasAttribute("alt") && !["presentation", "none"].includes(e.getAttribute("role")))
        counts.images_without_alt++;
    } else if (!named(e)) {
      if (e.tagName === "A") counts.unnamed_links++;
      else counts.unnamed_controls++;
    }
  }
  return counts;
}"""


async def inspect_accessibility(target, deadline):
    # Never spend the final portion of the route budget on advisory checks.
    remaining = deadline - time.perf_counter()
    if remaining <= .3:
        return None
    try:
        async with asyncio.timeout(min(.5, remaining / 3)):
            counts = await target.evaluate(_SCRIPT)
    except (TimeoutError, PlaywrightError):
        return None
    # Page-controlled values are untrusted, even from a browser evaluation.
    if not isinstance(counts, dict) or set(counts) != _FIELDS | _FLAGS:
        return None
    if any(type(counts[k]) is not int or not 0 <= counts[k] <= 1000 for k in _FIELDS):
        return None
    if any(type(counts[k]) is not bool for k in _FLAGS):
        return None
    elements = sum(counts[k] for k in _FIELDS - {"examined"})
    if elements > counts["examined"]:
        return None
    return {**counts, "findings": elements + counts["missing_title"] + counts["missing_language"]}


def summarize_accessibility(rows):
    tested = [r["accessibility"] for r in rows if r.get("application_ready")
              and r.get("page_outcome") in {"PASSED", "WARNING", "FAILED"} and r.get("accessibility")]
    return {"views": len(tested), "truncated_views": sum(s["truncated"] for s in tested),
            "findings": sum(s["findings"] for s in tested) if tested else None}
