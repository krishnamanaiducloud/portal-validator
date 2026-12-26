// Local, untrusted evidence. This component never reads or writes scan state.
(() => {
  "use strict";
  const host = document.getElementById("companion-import");
  if (!host) return;
  host.innerHTML = `
    <details class="technical-detail">
      <summary>Import a browser observation</summary>
      <p>Receive a check directly from your browser companion or choose a local file.
        Each unverified observation covers one view. It stays in this tab and does
        not change automated results, coverage or downloads.</p>
      <button id="companion-pair" type="button" class="secondary">Enable pairing in this tab</button>
      <p id="companion-pair-state" role="status" aria-live="polite"></p>
      <label class="field">Local observation file
        <input id="companion-file" type="file" accept=".json,application/json" autocomplete="off">
      </label>
      <p id="companion-observation" role="status" aria-live="polite"></p>
      <button id="companion-clear" type="button" class="secondary" hidden>Clear observation</button>
    </details>`;
  const fileInput = host.querySelector("#companion-file");
  const output = host.querySelector("#companion-observation");
  const clear = host.querySelector("#companion-clear");
  const descriptions = new Map(Object.entries({
    CHALLENGE_REQUIRED: "Possible browser challenge",
    AUTHENTICATION_REQUIRED: "Sign-in appears required",
    ACCESS_RESTRICTED: "Access appears restricted",
    RATE_LIMITED: "Rate limited",
    HTTP_ERROR: "Document HTTP error",
    REDIRECT_OR_OTHER_3XX: "Redirect or other 3xx response",
    ERROR_HEADING: "Error heading visible",
    LOADING: "View still loading",
    MARKER_VISIBLE: "Requested element visible",
    MARKER_MISSING: "Requested element absent or hidden",
    RENDERED: "Rendered text present",
    INCONCLUSIVE: "Insufficient render evidence"
  }));

  function describeMetrics(data) {
    const m = data.metrics;
    const r = m?.resources;
    const count = n => Number.isSafeInteger(n) && n >= 0 && n <= 2147483647;
    const groups = ["ok", "redirect", "client_error", "server_error", "unknown"];
    if (!m || !r || Object.keys(m).length !== 6 || Object.keys(r).length !== 7 ||
        ![m.links, m.visible_links, r.total, r.api, ...groups.map(k => r[k])].every(count) ||
        m.visible_links > m.links || r.api > r.total || groups.reduce((n, k) => n + r[k], 0) !== r.total ||
        ![m.ttfb_ms, m.dom_ms, m.load_ms].every(n => n === null || count(n))) throw new Error();
    const host = data.hostname;
    if (host !== undefined && (typeof host !== "string" || !/^[a-z0-9.-]{1,253}$/.test(host))) throw new Error();
    const timing = n => n === null ? "unavailable" : n + " ms";
    return [
      ...(host ? ["Reported host " + host] : []),
      m.visible_links + "/" + m.links + " visible web links",
      r.total + " resource entries (" + r.api + " fetch/XHR)",
      "2xx " + r.ok + ", 3xx " + r.redirect + ", 4xx " + r.client_error + ", 5xx " + r.server_error + ", unknown " + r.unknown,
      "First byte " + timing(m.ttfb_ms) + ", DOM ready " + timing(m.dom_ms) + ", load " + timing(m.load_ms),
      "Counts include any access screen. Link destinations and application health remain unverified."
    ].join(" · ");
  }

  function describe(raw) {
    if (typeof raw !== "string" || raw.length > 1024) throw new Error();
    const data = JSON.parse(raw);
    const {source, scope, observed_at: time, document_http_status: status, outcome} = data;
    // The companion uses only fixed, whitespace-free strings and integers.
    // Require its JSON encoding to reject duplicate keys and hidden payloads.
    if (JSON.stringify(data) !== raw.replace(/[ \t\r\n]/g, "") ||
        Object.keys(data).length !== 5 + Number("metrics" in data) + Number("hostname" in data) ||
        ("hostname" in data && !("metrics" in data)) || source !== "portal_validator_companion" ||
        scope !== "current_view" || !descriptions.has(outcome) ||
        typeof time !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(time) ||
        new Date(time).toISOString() !== time ||
        !(status === null || (Number.isInteger(status) && status >= 200 && status <= 599))) {
      throw new Error();
    }
    // Follow the popup's outcome precedence. A challenge can accompany any code.
    if (outcome !== "CHALLENGE_REQUIRED") {
      const expected = status === 401 ? "AUTHENTICATION_REQUIRED" :
        status === 403 ? "ACCESS_RESTRICTED" : status === 429 ? "RATE_LIMITED" :
        status >= 400 ? "HTTP_ERROR" : status >= 300 ? "REDIRECT_OR_OTHER_3XX" : null;
      if (expected ? expected !== outcome : ["RATE_LIMITED", "HTTP_ERROR", "REDIRECT_OR_OTHER_3XX"].includes(outcome)) {
        throw new Error();
      }
    }
    const summary = `Observed view · ${descriptions.get(outcome)} · Document HTTP ${status ?? "unavailable"} · ${new Date(time).toUTCString()}`;
    return "metrics" in data ? summary + " · " + describeMetrics(data) : summary;
  }

  let generation = 0;
  function reset() {
    generation++;
    fileInput.value = "";
    output.textContent = "";
    clear.hidden = true;
  }
  clear.addEventListener("click", () => { reset(); fileInput.focus(); });
  // Both grants belong to this document. A session only authorizes display
  // of untrusted, schema-checked data. It is never an API credential.
  const pair = host.querySelector("#companion-pair");
  const state = host.querySelector("#companion-pair-state");
  let pending = "", receiver = "", deadline = 0, timer, lastObserved = 0;
  function disconnect() {
    clearTimeout(timer);
    pending = receiver = "";
    delete host.dataset.pvPending;
    delete host.dataset.pvReceiver;
    pair.textContent = "Enable pairing in this tab";
    state.textContent = "Pairing is off.";
  }
  function arm(ms) {
    deadline = Date.now() + ms;
    clearTimeout(timer);
    timer = setTimeout(disconnect, ms);
  }
  if (self !== top || location.pathname !== "/" || location.search ||
      (location.protocol !== "https:" &&
       !(location.protocol === "http:" && ["127.0.0.1", "[::1]", "localhost"].includes(location.hostname)))) {
    pair.hidden = true;
    state.textContent = "Open the dashboard directly over HTTPS or loopback to pair.";
  }
  pair.addEventListener("click", () => {
    if (pair.hidden) return;
    if (pending || receiver) return disconnect();
    pending = Array.from(crypto.getRandomValues(new Uint8Array(16)),
      byte => byte.toString(16).padStart(2, "0")).join("");
    host.dataset.pvPending = pending;
    arm(120000);
    pair.textContent = "Cancel pairing";
    state.textContent = "Open Portal Validator from the extensions menu on this tab within two minutes. " +
      "Verify the displayed origin matches " + location.origin + " and choose Pair this dashboard.";
  });
  host.addEventListener("pv-pair", event => {
    if (!pending || event.detail !== pending || Date.now() >= deadline) return;
    receiver = pending;
    pending = "";
    delete host.dataset.pvPending;
    host.dataset.pvReceiver = receiver;
    lastObserved = Date.now() - 1;
    arm(1800000);
    pair.textContent = "Disconnect companion";
    state.textContent = "Ready for 30 minutes. Keep this tab open. On the page to check, open the companion and choose Validate this tab.";
    event.preventDefault();
  });
  host.addEventListener("pv-revoke", event => {
    if (!receiver || event.detail !== receiver) return;
    disconnect();
    event.preventDefault();
  });
  host.addEventListener("pv-observation", event => {
    const envelope = event.detail;
    if (!receiver || typeof envelope !== "string" || envelope.length > 1057 ||
        !envelope.startsWith(receiver + "\n") || Date.now() >= deadline) return;
    try {
      const raw = envelope.slice(receiver.length + 1);
      const label = describe(raw);
      const data = JSON.parse(raw);
      const observed = Date.parse(data.observed_at);
      const age = Date.now() - observed;
      if (!data.metrics || observed <= lastObserved || age > 30000 || age < -1000) return;
      lastObserved = observed;
      reset();
      output.textContent = "Companion delivery · " + label;
      clear.hidden = false;
      host.querySelector("details").open = true;
      event.preventDefault();
    } catch {
      // Reject malformed data without overwriting any prior observation.
    }
  });
  window.addEventListener("pagehide", () => { disconnect(); reset(); });
  fileInput.addEventListener("change", async () => {
    const [file] = fileInput.files;
    reset();
    if (!file) return;
    const selected = generation;
    clear.hidden = false;
    try {
      if (file.size > 1024) throw new Error();
      const observation = describe(await file.text());
      if (generation === selected) output.textContent = observation;
    } catch {
      if (generation === selected) output.textContent = "Invalid observation. Choose an unchanged companion JSON file.";
    }
  });
})();
