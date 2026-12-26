"use strict";

// Chrome serializes this function into the active tab's isolated world. Return
// only fixed categories and aggregate numbers, never page-controlled text.
function inspectView(selector, expectedOrigin) {
  if (!["http:", "https:"].includes(location.protocol) || location.origin !== expectedOrigin) return null;
  const navigation = performance.getEntriesByType("navigation")[0];
  // A previous document's response cannot describe a client-side route.
  const code = navigation?.name === location.href ? navigation.responseStatus : null;
  const status = Number.isInteger(code) && code >= 200 && code <= 599 ? code : null;
  const visible = element => element.checkVisibility({checkOpacity: true, checkVisibilityCSS: true,
                                                        opacityProperty: true, visibilityProperty: true})
    && Array.prototype.some.call(element.getClientRects(), rect => rect.width > 0 && rect.height > 0);
  const shows = css => Array.prototype.some.call(document.querySelectorAll(css), visible);
  const main = document.querySelector("main, [role=main]") || document.body;
  const heading = Array.from(main?.querySelectorAll("h1") || []).find(visible)?.innerText.trim() || "";
  let outcome;
  if (shows('#challenge-form, #cf-challenge-running, iframe[src*="challenges.cloudflare.com"], iframe[title*="captcha" i]')
      || /^(just a moment[.…]*|attention required! \| cloudflare)$/i.test(document.title.trim())
      || /^(verify (that )?you are (a )?human|checking your browser|performing security verification)\b/i.test(heading)) {
    outcome = "CHALLENGE_REQUIRED";
  } else if (status === 401) {
    outcome = "AUTHENTICATION_REQUIRED";
  } else if (status === 403) {
    outcome = "ACCESS_RESTRICTED";
  } else if (status === 429) {
    outcome = "RATE_LIMITED";
  } else if (status >= 400) {
    outcome = "HTTP_ERROR";
  } else if (status >= 300) {
    outcome = "REDIRECT_OR_OTHER_3XX";
  } else if (/^(access denied|forbidden|unauthorized|too many requests|sorry, you have been blocked)\b/i.test(heading)) {
    outcome = "ACCESS_RESTRICTED";
  } else if (shows('main input[type="password"], [role="main"] input[type="password"], [role="dialog"] input[type="password"], input[autocomplete="one-time-code"]')
      || (main === document.body && shows('input[type="password"]'))
      || /^(sign in|log in|login)( to .*)?$/i.test(heading)) {
    outcome = "AUTHENTICATION_REQUIRED";
  } else if (/^(404\b|page not found|internal server error|service unavailable)\b/i.test(heading)) {
    outcome = "ERROR_HEADING";
  } else if (document.readyState !== "complete"
      || shows('[aria-busy="true"], progress:not([value]), [role="progressbar"]:not([aria-valuenow])')) {
    outcome = "LOADING";
  } else if (selector) {
    try {
      outcome = shows(selector) ? "MARKER_VISIBLE" : "MARKER_MISSING";
    } catch {
      outcome = "INVALID_SELECTOR";
    }
  } else {
    outcome = main && visible(main) && main.innerText.trim().length >= 20 ? "RENDERED" : "INCONCLUSIVE";
  }
  // Resource Timing is a finite, document-wide buffer. Zero responseStatus
  // means withheld/unsupported, never a failed request or a successful one.
  const entries = performance.getEntriesByType("resource");
  const resources = {total: entries.length, api: 0, ok: 0, redirect: 0, client_error: 0, server_error: 0, unknown: 0};
  for (const row of entries) {
    if (["fetch", "xmlhttprequest"].includes(row.initiatorType)) resources.api++;
    const group = Math.floor(row.responseStatus / 100);
    resources[({2:"ok", 3:"redirect", 4:"client_error", 5:"server_error"})[group] || "unknown"]++;
  }
  const links = [...document.querySelectorAll("a[href]")].filter(a => ["https:", "http:"].includes(a.protocol));
  const ms = value => Number.isFinite(value) && value > 0 ? Math.round(value) : null;
  const current = navigation?.name === location.href ? navigation : null;
  const metrics = {
    links: links.length,
    visible_links: links.filter(visible).length,
    resources,
    ttfb_ms: ms(current?.responseStart),
    dom_ms: ms(current?.domContentLoadedEventEnd),
    load_ms: ms(current?.loadEventEnd)
  };
  return {document_http_status: status, outcome, metrics};
}

const messages = {
  CHALLENGE_REQUIRED: "A browser challenge appears to be present. Content remains unverified.",
  AUTHENTICATION_REQUIRED: "This view appears to require sign-in.",
  ACCESS_RESTRICTED: "Access appears restricted.",
  RATE_LIMITED: "The server limited requests. Wait before trying again.",
  HTTP_ERROR: "The browser observed an HTTP error for this document.",
  REDIRECT_OR_OTHER_3XX: "The document returned a 3xx response. Content remains unverified.",
  ERROR_HEADING: "A page error heading is visible.",
  LOADING: "This view appears busy. Check again when loading finishes.",
  MARKER_VISIBLE: "The requested element is visible.",
  MARKER_MISSING: "The requested element is absent or hidden.",
  INVALID_SELECTOR: "Enter a valid CSS selector and try again.",
  RENDERED: "The current view contains rendered text.",
  INCONCLUSIVE: "Too little evidence. Try a selector for a visible element."
};
const result = document.querySelector("#result");
const evidence = document.querySelector("#evidence");
const report = document.querySelector("#report");
const save = document.querySelector("#save");
function discardObservation() {
  evidence.hidden = true;
  document.querySelector("#delivery").textContent = "";
  report.textContent = "";
  if (save.hasAttribute("href")) URL.revokeObjectURL(save.href);
  save.removeAttribute("href");
}
window.addEventListener("pagehide", discardObservation);
document.querySelector("#check").addEventListener("submit", async event => {
  event.preventDefault();
  const button = document.querySelector("#check button");
  button.disabled = true;
  discardObservation();
  result.textContent = "Checking the current tab…";
  try {
    const [tab] = await addon.tabs.query({active: true, currentWindow: true});
    if (!/^https?:\/\//i.test(tab?.url)) throw new Error();
    const [{result: observation}] = await addon.scripting.executeScript({
      target: {tabId: tab.id},
      func: inspectView,
      args: [document.querySelector("#marker").value.trim(), new URL(tab.url).origin]
    });
    const {document_http_status, outcome, metrics} = observation;
    const current = await addon.tabs.get(tab.id);
    if (current.url !== tab.url || !current.active) throw new Error();
    const origin = new URL(tab.url);
    const share = document.querySelector("#site").checked;
    if (share && (origin.protocol !== "https:" || !/^[a-z0-9.-]{1,253}$/.test(origin.hostname))) {
      result.textContent = "Only HTTPS DNS hostnames can be included. Uncheck the hostname option to continue.";
      return;
    }
    result.textContent = messages[outcome];
    if (outcome === "INVALID_SELECTOR") return;
    document.querySelector("#status").textContent = `Document HTTP status ${document_http_status ?? "unavailable"}`;
    const r = metrics.resources;
    const timing = value => value === null ? "—" : value + " ms";
    document.querySelector("#summary").textContent = [
      ...(share ? [origin.hostname] : []),
      `Visible web links · ${metrics.visible_links} of ${metrics.links}`,
      `Resource entries · ${r.total} (${r.api} fetch/XHR)`,
      `2xx ${r.ok} · 3xx ${r.redirect} · 4xx ${r.client_error} · 5xx ${r.server_error} · unknown ${r.unknown}`,
      `First byte ${timing(metrics.ttfb_ms)} · DOM ready ${timing(metrics.dom_ms)} · load ${timing(metrics.load_ms)}`,
      "Counts cover this document, including any access screen. Link destinations were not requested."
    ].join("\n");
    report.textContent = JSON.stringify({
      source: "portal_validator_companion",
      scope: "current_view",
      observed_at: new Date().toISOString(),
      document_http_status,
      outcome,
      metrics,
      ...(share ? {hostname: origin.hostname} : {})
    }, null, 2);
    save.href = URL.createObjectURL(new Blob([report.textContent], {type: "application/json"}));
    evidence.hidden = false;
    await handoff.submit(tab, report.textContent);
  } catch {
    // Browser error strings can include the full active URL.
    result.textContent = "Unable to inspect this tab. Open the companion on an accessible HTTP or HTTPS page.";
  } finally {
    button.disabled = false;
  }
});
