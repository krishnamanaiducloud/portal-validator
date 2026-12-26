const FRONTEND_VERSION = '1.13.15.6-patched';
// The server pins this exact deferred script with SRI and a hash-versioned URL.
// Capture currentScript now; it is unavailable in subsequent async callbacks.
const frontendScript = document.currentScript;
const loadedFrontendSha256 = frontendScript?.dataset.frontendSha256 || null;
const loadedFrontendIntegrity = frontendScript?.integrity || null;
const byId = (id) => document.getElementById(id);
const form = byId('scan-form');
const authMode = byId('auth-mode');
const authFields = byId('auth-fields');
const runButton = byId('run-button');
const results = byId('results');
const progress = byId('progress');
const toast = byId('toast');
let lastReport = null;
let profileNames = [];
let refreshProfiles = new Set();
let profileMessage = '';
let routeSort = {key:'route_name', direction:1};
let routeStateFilter = '';
let apiSort = {key:'host', direction:1};
let resourceSort = {key:'transfer_size_bytes', direction:-1};
let failedSort = {key:'affected', direction:-1};
let issueSort = {key:'affected', direction:-1};
let progressTimer = null;
let activeDrilldown = 'all';
let apiFailureOnly = false;
let activeScanId = null;
let scrollSynchronizers = [];
let inspectedRoute = null;
let inspectTrigger = null;
let buildIdentityMismatch = false;
let buildIdentityCheck = null;
let scanSubmissionPending = false;
// A scan ID alone is insufficient while its create request is still pending.
// Keep a local generation through every asynchronous step as well.
let scanGeneration = 0;
class StaleScanResponse extends Error {}
const isCurrentScan = (generation, scanId = null) => generation === scanGeneration && (scanId === null || activeScanId === scanId);

function assertCurrentScan(generation, scanId = null) {
  if (!isCurrentScan(generation, scanId)) throw new StaleScanResponse('Superseded scan response ignored.');
}

function clearReportResults() {
  lastReport = null;
  comparisonVersion++;
  byId('comparison-data').replaceChildren();
  byId('comparison-message').textContent = '';
  results.hidden = true;
  delete results.dataset.scanId;
  closeRouteResultsFullscreen();
  closeRouteInspector(false);
  byId('evidence-panel').hidden = true;
  byId('authentication-failure').hidden = true;
  ['summary','coverage','coverage-dimensions','page-outcomes','start-page-status','result-list','api-list','resource-list',
    'resource-summary','failed-endpoint-list','security-list','security-raw','raw-report',
    'navigation-coverage-metrics','navigation-tree','scan-diagnostics-content',
    'authentication-diagnostic-list','authentication-failure-details','evidence-content'].forEach((id) => byId(id).replaceChildren());
  ['api-count','resource-count','resource-scope','failed-endpoint-count',
    'navigation-coverage-limitations','authentication-diagnostic-count'].forEach((id) => { byId(id).textContent = ''; });
  byId('authentication-diagnostics').hidden = true;
  ['route-state-overview','authentication-action','post-approval-action'].forEach((id) => { byId(id).hidden = true; byId(id).replaceChildren(); });
  routeStateFilter = '';
  Object.values(tablePagination).forEach((state) => { state.page = 0; state.key = ''; });
}
// Panel preferences contain dimensions only, never report or authentication data.
const panelSizes = {};

function initializeResizablePanel(kind, minimum) {
  const panel = byId(kind === 'route-results' ? 'route-results-panel' : kind);
  const handle = byId(`${kind}-resize`);
  const expand = byId(`${kind}-expand`);
  const storageKey = `portal-validator.${kind}-size`;
  let saved = {};
  try { saved = JSON.parse(sessionStorage.getItem(storageKey) || '{}') || {}; }
  catch (_) { /* Dimensions remain session-local when storage is unavailable. */ }
  const state = {height:Number.isFinite(saved.height) ? saved.height : null, expanded:saved.expanded === true};
  const maximum = () => Math.max(minimum, Math.floor(window.innerHeight * .9));
  const persist = () => {
    try { sessionStorage.setItem(storageKey, JSON.stringify(state)); }
    catch (_) { /* In-memory preferences still work without session storage. */ }
  };
  const apply = () => {
    panel.classList.toggle('expanded', state.expanded);
    if (state.expanded) panel.style.height = `${maximum()}px`;
    else if (state.height !== null) panel.style.height = `${Math.max(minimum, Math.min(maximum(), state.height))}px`;
    else panel.style.removeProperty('height');
    expand.textContent = state.expanded ? 'Collapse' : 'Expand';
    expand.setAttribute('aria-expanded', String(state.expanded));
    handle.setAttribute('aria-valuemin', String(minimum));
    handle.setAttribute('aria-valuemax', String(maximum()));
    handle.setAttribute('aria-valuenow', String(Math.round(panel.getBoundingClientRect().height || state.height || minimum)));
    refreshScrollSync();
  };
  const resize = (height) => {
    state.height = Math.max(minimum, Math.min(maximum(), Math.round(height)));
    state.expanded = false;
    apply();
    persist();
  };
  let drag = null;
  handle.addEventListener('pointerdown', (event) => {
    if (event.button !== 0) return;
    drag = {y:event.clientY,height:panel.getBoundingClientRect().height};
    handle.setPointerCapture(event.pointerId);
    handle.focus({preventScroll:true});
    event.preventDefault();
  });
  handle.addEventListener('pointermove', (event) => {
    if (drag) resize(drag.height + event.clientY - drag.y);
  });
  const finishDrag = () => { drag = null; };
  handle.addEventListener('pointerup', finishDrag);
  handle.addEventListener('pointercancel', finishDrag);
  handle.addEventListener('lostpointercapture', finishDrag);
  handle.addEventListener('keydown', (event) => {
    const current = panel.getBoundingClientRect().height;
    const step = event.shiftKey ? 100 : 25;
    const changes = {ArrowUp:current-step,ArrowDown:current+step,Home:minimum,End:maximum()};
    if (!(event.key in changes)) return;
    event.preventDefault();
    resize(changes[event.key]);
  });
  expand.addEventListener('click', () => {
    state.expanded = !state.expanded;
    apply();
    persist();
  });
  window.addEventListener('resize', apply);
  if (window.ResizeObserver && kind === 'route-inspector') {
    // Preserve the existing native CSS resize grip as well as the accessible
    // handle. Only an explicit inline height change represents user resizing.
    new ResizeObserver(() => {
      const height = Number.parseFloat(panel.style.height);
      if (!panel.hidden && !panel.closest('dialog[open]') && !state.expanded && Number.isFinite(height) && height !== state.height) resize(height);
    }).observe(panel);
  }
  panelSizes[kind] = {apply};
  apply();
}

function closeRouteResultsFullscreen() {
  const dialog = byId('route-results-dialog');
  if (!dialog.open) return;
  dialog.close();
  byId('route-results-host').append(byId('route-results-panel'));
  byId('route-results-fullscreen').textContent = 'Full screen';
  byId('route-results-close').hidden = true;
  panelSizes['route-results'].apply();
  byId('route-results-fullscreen').focus({preventScroll:true});
}

function toggleRouteResultsFullscreen() {
  const dialog = byId('route-results-dialog');
  if (dialog.open) { closeRouteResultsFullscreen(); return; }
  dialog.append(byId('route-results-panel'));
  byId('route-results-fullscreen').textContent = 'Exit full screen';
  byId('route-results-close').hidden = false;
  dialog.showModal();
  byId('route-results-close').focus({preventScroll:true});
  refreshScrollSync();
}

const escapeHtml = (value) => String(value ?? '').replace(/[&<>'"]/g, (char) => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[char]));
const splitList = (value) => value.split(',').map((item) => item.trim()).filter(Boolean);
const statusClass = (value) => String(value || 'NOT_TESTED').toLowerCase().replaceAll('_', '-');
const authOutcomes = new Set(['AUTH_REQUIRED','AUTHENTICATION_REQUIRED','AUTHENTICATION_BLOCKED','AUTH_FAILED','AUTH_TIMEOUT','MFA_REQUIRED','SESSION_EXPIRED']);
const accessOutcomes = new Set(['ACCESS_RESTRICTED','CHALLENGE_REQUIRED','AUTHORIZATION_DENIED']);
const failureOutcomes = new Set(['TLS_ERROR','DNS_ERROR','NETWORK_ERROR','HTTP_ERROR','TIMEOUT','ACTIVATION_TIMEOUT','NAVIGATION_ERROR','VALIDATION_FAILED','PAGE_RENDER_ERROR','FAIL']);
const NAVIGATION_OUTCOME_LABELS = {DOCUMENT_NAVIGATION:'Page load',HISTORY_NAVIGATION:'History route',HASH_NAVIGATION:'Hash route',
  IN_PAGE_ACTIVATION:'In-page view',DIALOG_ACTIVATION:'Dialog',OVERLAY_ACTIVATION:'Popover',POPUP_NAVIGATION:'New tab',
  IFRAME_NAVIGATION:'Frame',EXTERNAL_NAVIGATION:'External',NO_OBSERVABLE_CHANGE:'No change',POLICY_BLOCKED:'Blocked',
  ACTIVATION_TIMEOUT:'Timed out'};
const passOutcomes = new Set(['PASS','PASS_WITH_WARNINGS']);
const terminalStates = new Set(['COMPLETED','PARTIAL','FAILED','CANCELLED']);
const numericRouteKeys = new Set(['status','load_ms','api_failures','resource_failure_count','console_count','warning_findings','details']);

// Sort on the value each cell displays; arrays and objects compare as text.
function displayedSortValue(value) {
  if (Array.isArray(value)) return value.map((part) => typeof part === 'object' && part ? (part.source || part.type || JSON.stringify(part)) : part).join(', ');
  if (value && typeof value === 'object') return Object.keys(value).sort().join(', ');
  return value;
}

function routeSortValue(item, key) {
  if (key === 'classification') return item.page_outcome || item.classification;
  if (key === 'route_name') return item.route_name || item.route_label;
  if (key === 'display_path') return routeDisplay(item).path;
  if (key === 'navigation_hierarchy') return item.navigation_hierarchy?.length ? item.navigation_hierarchy.join(' › ') : [item.parent_route_name,item.route_name || item.route_label].filter(Boolean).join(' › ');
  if (key === 'discovery_sources') return routeDiscoverySources(item);
  // Details opens the route evidence and timing breakdown; sort by route time.
  if (key === 'details') return item.total_validation_ms ?? item.performance_timing?.total_validation_ms ?? item.elapsed_ms;
  return displayedSortValue(item[key]);
}

function apiSortValue(item, key) {
  if (key === 'policies') return apiDisplayPolicies(item).join(', ');
  if (key === 'traffic_role') return item.traffic_role || 'UNCLASSIFIED';
  return displayedSortValue(item[key]);
}
const numericApiKeys = new Set(['calls','status_2xx','status_3xx','status_4xx','status_5xx','network_failures','route_count','allowed_calls','blocked_count','application_bootstrap_phase_count','authentication_phase_count','route_validation_phase_count','session_refresh_phase_count','average_duration_ms','worst_duration_ms','failure_count']);
const numericResourceKeys = new Set(['transfer_size_bytes','encoded_body_size_bytes','decoded_body_size_bytes','duration_ms','status']);
const numericIssueKeys = new Set(['affected']);
const postDiagnosticFields = [
  ['total_http_requests_observed','Total HTTP requests observed'],
  ['post_requests_observed','POST requests observed'],
  ['post_requests_allowed','POST requests allowed'],
  ['post_requests_blocked','POST requests blocked'],
  ['approved_read_only_post_endpoints','Approved read-only POST endpoints'],
  ['unverified_post_endpoints','Unverified POST endpoints'],
  ['post_requests_without_completed_responses','POST requests without completed responses'],
  ['unique_post_endpoints_reported','Unique POST endpoints reported'],
];

function showBuildIdentity(metadata) {
  const validSha = (value) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  const hashKnown = validSha(loadedFrontendSha256) && validSha(metadata.frontend_sha256);
  const versionMismatch = typeof metadata.version === 'string' && metadata.version !== FRONTEND_VERSION;
  const hashMismatch = hashKnown && loadedFrontendSha256 !== metadata.frontend_sha256;
  const sourceStatus = metadata.source_integrity?.status || 'UNVERIFIED';
  const integrityPinned = typeof loadedFrontendIntegrity === 'string' && loadedFrontendIntegrity.startsWith('sha256-');
  const confirmedCompatible = metadata.version === FRONTEND_VERSION && hashKnown && !hashMismatch && sourceStatus !== 'MISMATCH';
  buildIdentityMismatch = versionMismatch || hashMismatch || sourceStatus === 'MISMATCH' || (buildIdentityMismatch && !confirmedCompatible);
  const frontendStatus = versionMismatch || hashMismatch ? 'MISMATCH' : hashKnown && integrityPinned ? 'MATCHED' : 'UNVERIFIED';
  const sourceVerified = sourceStatus === 'VERIFIED';
  const state = buildIdentityMismatch ? 'MISMATCH' : frontendStatus === 'MATCHED' && sourceVerified ? 'VERIFIED' : 'UNVERIFIED';
  const commit = typeof metadata.git_commit === 'string' && /^[a-f0-9]{40}$/.test(metadata.git_commit) ? metadata.git_commit : null;
  byId('build-identity').dataset.status = state;
  byId('build-summary').textContent = `Build ${metadata.version || 'unknown'} · ${commit ? commit.slice(0, 12) : 'commit unknown'} · Frontend ${frontendStatus.toLowerCase()} · Source ${sourceStatus.toLowerCase()}`;
  const fields = {
    'Backend version':metadata.version || 'Unknown',
    'Loaded frontend version':FRONTEND_VERSION,
    'Git commit':commit || 'Unknown',
    'Build timestamp':metadata.build_timestamp || 'Unknown',
    'Image digest':metadata.image_digest || 'Unknown',
    'Backend frontend SHA-256':metadata.frontend_sha256 || 'Unknown',
    'Loaded frontend SHA-256':loadedFrontendSha256 || 'Unverified: no server hash marker',
    'Browser integrity check':integrityPinned ? 'Pinned with SHA-256 SRI' : 'Unverified',
    'Source integrity':metadata.source_integrity?.reason || 'No source verification information available.',
  };
  byId('build-details').innerHTML = Object.entries(fields).map(([label,value]) => `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>`).join('');
  byId('build-mismatch').hidden = !buildIdentityMismatch;
  if (buildIdentityMismatch || (!scanSubmissionPending && !activeScanId && progress.hidden)) runButton.disabled = buildIdentityMismatch;
  return !buildIdentityMismatch;
}

async function verifyBuildIdentity() {
  if (buildIdentityCheck) return buildIdentityCheck;
  buildIdentityCheck = (async () => {
    try {
      return showBuildIdentity(await requestJson('/api/diagnostics/build', {cache:'no-store'}, 'Build identity request'));
    } catch (_) {
      // Missing metadata is visibly unverified. A previously confirmed mismatch
      // remains blocked until a successful check establishes compatible files.
      byId('build-identity').dataset.status = buildIdentityMismatch ? 'MISMATCH' : 'UNVERIFIED';
      byId('build-summary').textContent = `Frontend ${FRONTEND_VERSION} · Build metadata unavailable; deployment identity unverified`;
      return !buildIdentityMismatch;
    } finally { buildIdentityCheck = null; }
  })();
  return buildIdentityCheck;
}
const apiLifecycleSummaryFields = [
  ['api_requests_observed','Requests observed'],
  ['api_requests_allowed','Requests allowed'],
  ['api_requests_sent','Requests sent'],
  ['api_requests_responded','HTTP responses received'],
  ['api_responses_completed','Responses completed'],
  ['api_http_failures','Confirmed HTTP failures'],
  ['api_requests_failed','Target request failures'],
  ['api_requests_blocked','Policy-blocked requests'],
  ['api_requests_canceled','Canceled requests'],
  ['api_requests_incomplete','Incomplete requests'],
  ['api_requests_not_actively_tested','Not actively tested'],
];

// Preferences contain column names only, never scan data or credentials. Unknown
// keys default to visible, so a newly introduced column is not silently hidden.
const tableColumns = {
  api: [
    ['method','Method','HTTP method naturally attempted by the application.',true],
    ['host','Host','Sanitized destination hostname.'],
    ['endpoint','Endpoint','Normalized sanitized API path; queries and bodies are not captured.',true],
    ['calls','Calls','Total naturally observed calls for this normalized API.'],
    ['status_2xx','2xx','Successful HTTP responses.'],
    ['status_3xx','3xx','Redirect HTTP responses.'],
    ['status_4xx','4xx','Client-error HTTP responses.'],
    ['status_5xx','5xx','Server-error HTTP responses.'],
    ['network_failures','Network','Unblocked calls that failed without a valid HTTP response.'],
    ['route_count','Routes','Number of distinct logical routes on which this API was observed.'],
    ['allowed_calls','Allowed','Calls permitted by the validator policy.'],
    ['blocked_count','Blocked','Calls prevented by the validator before reaching the target.'],
    ['application_bootstrap_phase_count','Bootstrap Calls','Calls attributed to initial application or microfrontend bootstrap.'],
    ['authentication_phase_count','Auth Calls','Calls attributed to authentication/session establishment.'],
    ['route_validation_phase_count','Route Calls','Calls attributed to normal route activation.'],
    ['session_refresh_phase_count','Refresh Calls','Recognized authentication/session/token-refresh calls; ordinary route calls are not refresh traffic.'],
    ['average_duration_ms','Average Time (ms)','Mean actual completed API response duration in milliseconds; excludes blocked and no-response calls.'],
    ['worst_duration_ms','Worst Time (ms)','Maximum actual completed API response duration in milliseconds.'],
    ['observation_outcome','Request lifecycle','Observed lifecycle; blocked attempts remain visible as BLOCKED_BY_POLICY, not target failures.'],
    ['traffic_role','Traffic role','Evidence-based authentication, challenge, configuration, business, or unclassified traffic; independent of request authorization.'],
    ['policies','Policy','Observed read-only approval/block decisions. No bodies are retained; explicit GraphQL query rules inspect operation types in memory.'],
    ['response_status_counts','Response status','Actual observed HTTP response codes and their call counts. N/A means no HTTP response was observed.'],
    ['failure_count','Failures','Observed target HTTP, network, and response-body failures; excludes validator blocks and canceled requests.'],
    ['routes_using_endpoint','Associated routes','Logical portal routes or UI views on which this endpoint was naturally observed.'],
    ['authentication_classifications','Auth classification','Observed authentication-bootstrap/session-refresh purpose; independent of read-only approval and target health.'],
    ['post_classifications','POST classification','Evidence-based POST observation, approval, blocking, authentication, and network-failure labels. Multiple labels can apply to one call.'],
    ['validation_outcome','Observed result','Result of passive browser observation; a URL alone does not establish successful validation.'],
    ['active_validation_status','Active test','Whether a separate endpoint test was performed. Natural browser activity is passive observation.'],
    ['validation_reason','Result reason','Safe explanation of incomplete, failed, blocked, or passively observed requests.'],
    ['traffic_class','Traffic class','Purpose of the traffic from metadata only: authentication, business API, configuration/bootstrap, static asset, third-party dependency, or unknown.'],
  ],
  route: [
    ['classification','Outcome','Passed means all enabled page checks passed without warnings. Blocked and unverified pages have no confirmed health result.'],
    ['route_name','Route Name','Route name derived from navigation labels or safe metadata.'],
    ['display_path','Page URL','Sanitized page URL, with the original request shown after a redirect.',true],
    ['navigation_type','Navigation','How the route was activated.'],
    ['status','Document HTTP','Main-document HTTP response, or N/A for a same-document SPA transition.'],
    ['load_ms','Time','Application performance time, excluding intentional validator observation; inspect route timings for the precise basis.'],
    ['api_failures','API','API health for naturally observed route activity.'],
    ['resource_failure_count','Resources','Observed subresource health; separate from main navigation.'],
    ['console_count','Console','JavaScript console/page-error health.'],
    ['authentication_status','Auth','Authentication/session classification.'],
    ['tls_status','TLS','Verified browser TLS trust; not an origin-certificate inspection claim.'],
    ['warning_findings','Warnings','Count and drill-down of sanitized non-fatal findings.'],
    ['details','Details','Route evidence and timing breakdown.'],
    ['navigation_hierarchy','Navigation hierarchy','Parent and child navigation labels; distinct UI states retain their logical route identity.'],
    ['discovery_sources','Discovery source','How the route was discovered, separate from its display-name source.'],
    ['route_state','Route state','How far the browser got: VALIDATED needs a loaded view with observed application readiness; RENDERED loaded but never became ready.'],
  ],
  resource: [
    ['type','Type','Naturally observed browser resource type.'],
    ['host','Host','Sanitized destination hostname.'],
    ['path','Resource','Sanitized resource path; no additional download is made.',true],
    ['transfer_size_bytes','Transfer','Browser transfer bytes, including headers where available. N/A means unknown.'],
    ['encoded_body_size_bytes','Encoded','Compressed response body bytes where available.'],
    ['decoded_body_size_bytes','Decoded','Decompressed response body bytes where available.'],
    ['duration_ms','Duration','Browser-observed resource duration in milliseconds.'],
    ['route','Routes','Logical route on which the resource was observed.'],
    ['status','Status','Observed HTTP status; N/A means no response status was available.'],
    ['size_categories','Size warning','Warnings evaluated against the effective UI-configured byte thresholds.'],
    ['health','Health','Failed resource observations do not automatically fail main-document navigation.'],
  ],
};
const columnPreferences = {};
const tablePagination = Object.fromEntries(['route','api','resource'].map((kind) => [kind, {page:0,size:50,key:''}]));

function paginateTable(kind, items) {
  const state = tablePagination[kind];
  const controls = kind === 'route' ? ['result-search','result-filter','navigation-filter'] : kind === 'api' ? ['api-search','api-method-filter','api-status-filter','api-policy-filter','api-route-filter','api-role-filter','api-lifecycle-filter','api-response-filter','api-failure-type-filter','api-failed-only'] : ['resource-search','resource-type-filter','resource-route-filter','resource-status-filter','resource-failed-only','resource-large-only'];
  const filters = controls.map((id) => { const input = byId(id); return input.type === 'checkbox' ? input.checked : input.value; });
  const sort = kind === 'route' ? routeSort : kind === 'api' ? apiSort : resourceSort;
  const key = JSON.stringify([filters,sort,activeDrilldown,apiFailureOnly,items.map((item) => item.route_id || item.canonical_route || item.url || [item.method,item.host,item.endpoint,item.path])]);
  if (key !== state.key) { state.page = 0; state.key = key; }
  const pages = Math.max(1, Math.ceil(items.length / state.size));
  state.page = Math.min(state.page, pages - 1);
  const start = state.page * state.size;
  byId(`${kind}-page-status`).textContent = items.length ? `${start + 1}–${Math.min(start + state.size, items.length)} of ${items.length} · Page ${state.page + 1} of ${pages}` : '0 records';
  byId(`${kind}-page-prev`).disabled = state.page === 0;
  byId(`${kind}-page-next`).disabled = state.page + 1 >= pages;
  return items.slice(start, start + state.size);
}

function loadColumnPreferences(kind) {
  try {
    const value = JSON.parse(localStorage.getItem(`portal-validator.${kind}-columns`) || '{}');
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch (_) { return {}; }
}

function applyColumnVisibility(kind) {
  const columns = tableColumns[kind];
  const table = byId(`${kind}-table-wrap`).querySelector('table');
  columns.forEach(([key,,,required], index) => table.classList.toggle(`hide-column-${index + 1}`, !required && columnPreferences[kind][key] === false));
  document.querySelectorAll(`[data-column-kind="${kind}"]`).forEach((input) => { input.checked = input.disabled || columnPreferences[kind][input.dataset.columnKey] !== false; });
  refreshScrollSync();
}

function saveColumnPreferences(kind) {
  try { localStorage.setItem(`portal-validator.${kind}-columns`, JSON.stringify(columnPreferences[kind])); }
  catch (_) { /* Session-only preferences still work when browser storage is disabled. */ }
  applyColumnVisibility(kind);
}

function setupTableControls(kind) {
  columnPreferences[kind] = loadColumnPreferences(kind);
  const tools = document.querySelector(kind === 'api' ? '.api-tools' : kind === 'resource' ? '.resource-tools' : '.report-tools');
  const headers = document.querySelectorAll(`#${kind}-table-wrap th`);
  tableColumns[kind].forEach(([key,label,description], index) => {
    const header = headers[index];
    if (!header) return;
    header.title = description;
    const button = header.querySelector('button');
    if (button) button.textContent = label;
    else header.textContent = label;
  });
  const controls = document.createElement('div');
  controls.className = 'table-controls';
  controls.innerHTML = `<details class="columns-control" id="${kind}-columns"><summary>Columns</summary><div class="columns-panel"><div class="column-actions"><button type="button" data-column-action="all">Select all</button><button type="button" data-column-action="clear">Clear all</button><button type="button" data-column-action="reset">Reset default</button></div><p>Identifying columns remain visible.</p>${tableColumns[kind].map(([key,label,description,required]) => `<label title="${escapeHtml(description)}"><input type="checkbox" data-column-kind="${kind}" data-column-key="${key}" ${required ? 'disabled' : ''}> ${escapeHtml(label)}</label>`).join('')}</div></details><label class="field density-control"><span>Density</span><select id="${kind}-density" aria-label="${kind === 'api' ? 'API' : kind === 'resource' ? 'Resource' : 'Route'} table density"><option value="compact">Compact</option><option value="comfortable">Comfortable</option></select></label>`;
  tools.append(controls);
  controls.querySelectorAll('[data-column-kind]').forEach((input) => input.addEventListener('change', () => {
    columnPreferences[kind][input.dataset.columnKey] = input.checked;
    saveColumnPreferences(kind);
  }));
  controls.querySelectorAll('[data-column-action]').forEach((button) => button.addEventListener('click', () => {
    const action = button.dataset.columnAction;
    columnPreferences[kind] = action === 'reset' ? {} : Object.fromEntries(tableColumns[kind].map(([key,,,required]) => [key, Boolean(required || action === 'all')]));
    saveColumnPreferences(kind);
  }));
  const table = byId(`${kind}-table-wrap`).querySelector('table');
  table.dataset.density = 'compact';
  const pager = document.createElement('div');
  pager.className = 'table-pagination';
  pager.innerHTML = `<label class="field"><span>Rows per page</span><select id="${kind}-page-size" aria-label="${kind} rows per page"><option>25</option><option selected>50</option><option>100</option><option>250</option></select></label><button type="button" class="secondary" id="${kind}-page-prev">Previous</button><span id="${kind}-page-status" role="status" aria-live="polite"></span><button type="button" class="secondary" id="${kind}-page-next">Next</button>`;
  byId(`${kind}-table-wrap`).after(pager);
  const render = kind === 'route' ? renderRows : kind === 'api' ? renderApiInventory : renderResourceDetails;
  byId(`${kind}-page-size`).addEventListener('change', (event) => { tablePagination[kind].size = Number(event.target.value); tablePagination[kind].page = 0; render(); });
  byId(`${kind}-page-prev`).addEventListener('click', () => { tablePagination[kind].page -= 1; render(); });
  byId(`${kind}-page-next`).addEventListener('click', () => { tablePagination[kind].page += 1; render(); });
  byId(`${kind}-density`).addEventListener('change', (event) => { table.dataset.density = event.target.value; refreshScrollSync(); });
  applyColumnVisibility(kind);
}

function addReadPostOperation() {
  const row = document.createElement('div');
  row.className = 'read-post-operation';
  row.innerHTML = '<label class="field"><span>Method</span><select class="operation-method" aria-label="Approved method"><option>POST</option></select></label><label class="field"><span>Host</span><input class="operation-host" placeholder="api.example.net" autocomplete="off" required></label><label class="field"><span>Path type</span><select class="operation-path-type"><option value="path">Exact path</option><option value="path_pattern">Bounded pattern</option></select></label><label class="field"><span>Path</span><input class="operation-path" placeholder="/v1/search" autocomplete="off" required></label><label class="field"><span>Description (optional)</span><input class="operation-description" maxlength="200" placeholder="Owner-approved read operation"></label><button type="button" class="secondary remove-operation">Remove</button>';
  row.querySelector('.remove-operation').addEventListener('click', () => row.remove());
  const graphql = document.createElement('label');
  graphql.className = 'filter-check';
  graphql.innerHTML = '<input type="checkbox" class="operation-graphql"> GraphQL queries only';
  graphql.title = 'Require an explicit GraphQL query; mutations, subscriptions and unverified persisted operations remain blocked. Bodies are never logged or replayed.';
  row.querySelector('.remove-operation').before(graphql);
  byId('read-post-operations').append(row);
}

function approvedReadPostOperations() {
  const rows = [...document.querySelectorAll('.read-post-operation')];
  return rows.map((row) => {
    const host = row.querySelector('.operation-host').value.trim().toLowerCase().replace(/\.$/, '');
    const path = row.querySelector('.operation-path').value.trim();
    const pathType = row.querySelector('.operation-path-type').value;
    if (!host || /[\s/?#@:*]/.test(host) || !/^[a-z0-9.-]+$/.test(host) || host.split('.').some((label) => !label || label.startsWith('-') || label.endsWith('-'))) throw new Error('Approved POST host must be an exact hostname, without a scheme, credentials, port or wildcard.');
    if (!path.startsWith('/') || /[\s?#*\\]/.test(path) || path.includes('//') || path.split('/').some((part) => ['.','..'].includes(part))) throw new Error('Approved POST path must be a normalized absolute path without queries, wildcards, or traversal.');
    if (pathType === 'path_pattern') {
      const segments = path.split('/').filter(Boolean);
      if (segments.filter((segment) => segment !== '{segment}').length < 2 || segments.some((segment) => /[{}]/.test(segment) && segment !== '{segment}')) throw new Error('A bounded POST pattern requires at least two literal path segments and only {segment} placeholders.');
    } else if (/[{}]/.test(path)) throw new Error('Use Bounded pattern for {segment} placeholders.');
    const description = row.querySelector('.operation-description').value.trim();
    return {method:'POST',host,[pathType]:path,...(description ? {description} : {}),...(row.querySelector('.operation-graphql').checked ? {graphql_queries_only:true} : {})};
  });
}

function configuredAuthenticationHosts() {
  return [...new Set(byId('authentication-hosts').value.split(/[,\s]+/)
    .map(host => host.trim().toLowerCase().replace(/\.$/, '')).filter(Boolean))];
}

function updateAuthenticationConfigurationNote() {
  const count = configuredAuthenticationHosts().length;
  byId('authentication-configuration-note').textContent = count
    ? `${count} authentication host${count === 1 ? '' : 's'} submitted manually. Optional operator-approved policy may add hosts. Network, TLS, protocol and transaction checks still apply.`
    : authMode.value === 'storage_state'
      ? 'No authentication hosts entered manually. Optional operator-approved policy may supply approvals. A restored session may work, but authentication POST exceptions require exact approved hosts. A profile does not grant host approval.'
      : 'No authentication hosts entered manually. Public websites do not require a profile. Submit exact approved identity-provider hosts or use operator-approved policy only if an authorized SSO flow requires them.';
}

function phaseConfiguration() {
  const configuration = {};
  const fields = {navigation_timeout_ms:'navigation-timeout',authentication_timeout_ms:'authentication-timeout',api_timeout_ms:'api-timeout',readiness_timeout_ms:'readiness-timeout',per_route_timeout_ms:'per-route-timeout',discovery_timeout_ms:'discovery-timeout',session_refresh_interval_ms:'session-refresh-interval',concurrency_limit:'concurrency-limit'};
  for (const [name,id] of Object.entries(fields)) {
    const input = byId(id);
    if (!input.value.trim()) continue;
    const value = Number(input.value);
    if (!Number.isInteger(value) || value < Number(input.min) || (input.max !== '' && value > Number(input.max))) {
      throw new Error(`${input.closest('label').querySelector('span').textContent} must be an integer of at least ${input.min}${input.max !== '' ? ` and at most ${input.max}` : ''}.`);
    }
    configuration[name] = value;
  }
  const readiness = byId('readiness-selector').value.trim();
  if (readiness) configuration.readiness_selector = readiness;
  const readinessEvent = byId('readiness-event').value.trim();
  if (readinessEvent) {
    if (!/^[A-Za-z][A-Za-z0-9_.:-]{0,127}$/.test(readinessEvent)) throw new Error('Readiness event must be a valid event name of at most 128 characters.');
    configuration.readiness_event = readinessEvent;
  }
  const hosts = configuredAuthenticationHosts();
  if (hosts.length) configuration.authentication_hosts = hosts;
  return configuration;
}

function notify(message, isError = false) {
  toast.textContent = message;
  toast.className = `toast show${isError ? ' error' : ''}`;
  window.setTimeout(() => { toast.className = 'toast'; }, 5200);
}

function sanitizedResponseText(value) {
  return String(value || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 300);
}

async function requestJson(url, options = {}, operation = 'Request') {
  const response = await fetch(url, options);
  const contentType = (response.headers.get('content-type') || '').toLowerCase();
  const raw = await response.text();
  let data = null;
  if (contentType.includes('application/json') && raw) {
    try { data = JSON.parse(raw); }
    catch (_) { data = null; }
  }
  if (!response.ok) {
    const status = `${response.status}${response.statusText ? ` ${response.statusText}` : ''}`;
    let reason = data && typeof data.detail === 'string' ? data.detail : data
      ? 'The request configuration was rejected.' : sanitizedResponseText(raw);
    if (response.status === 422 && Array.isArray(data?.errors)) {
      reason += ' ' + data.errors.slice(0, 3).map(error => `${error.field}: ${error.message}`).join(' ');
    }
    if (response.status === 504) reason = 'The gateway ended this request before it completed. Retry the operation or contact the platform team if short status requests also time out.';
    const error = new Error(`${operation} failed · HTTP ${status}${reason ? ` · ${reason}` : ''}`);
    error.status = response.status;
    throw error;
  }
  if (!contentType.includes('application/json') || data === null) {
    throw new Error(`${operation} failed · The server returned an unexpected non-JSON response.`);
  }
  return data;
}

function renderAuthFields() {
  const profileOptions = profileNames.length
    ? `<option value="">Choose a profile</option>${profileNames.map((name) => `<option value="${escapeHtml(name)}">${escapeHtml(name)}${refreshProfiles.has(name) ? ' · auto refresh' : ''}</option>`).join('')}`
    : '<option value="" disabled selected>No valid profiles mounted</option>';
  const profileHelp = profileMessage || 'Profiles are discovered from the read-only /auth mount.';
  const templates = {
    none: '<div class="empty-auth">No credentials will be sent. Best for public portals.</div>',
    basic: '<div class="field-grid"><label class="field"><span>Username</span><input id="auth-username" autocomplete="username"></label><label class="field"><span>Password</span><input id="auth-password" type="password" autocomplete="current-password"></label></div>',
    bearer: '<label class="field"><span>Bearer token</span><input id="auth-token" type="password" autocomplete="off" placeholder="Token is never stored or returned"></label>',
    headers: '<label class="field"><span>Custom headers</span><textarea id="auth-headers" rows="4" placeholder="X-API-Key: value&#10;X-Portal-Context: validation"></textarea><small>One header per line. Unsafe transport headers are blocked.</small></label>',
    cookies: '<label class="field"><span>Session cookies</span><textarea id="auth-cookies" rows="4" placeholder="session_id=value&#10;portal_context=value"></textarea><small>One name=value pair per line, scoped to approved portal hosts.</small></label>',
    storage_state: `<label class="field"><span>Mounted SSO profile</span><select id="auth-profile" ${profileNames.length ? '' : 'disabled'}>${profileOptions}</select><small>${escapeHtml(profileHelp)} Session state supplies no host approvals. Changing profiles preserves manually entered approvals. A companion profile.refresh.json enables silent browser refresh; refreshed state stays private in the pod.</small></label>`,
  };
  authFields.innerHTML = templates[authMode.value];
  updateAuthenticationConfigurationNote();
}

function readHeaders() {
  const headers = {};
  for (const line of (byId('auth-headers')?.value || '').split('\n')) {
    if (!line.trim()) continue;
    const index = line.indexOf(':');
    if (index < 1) throw new Error('A custom header line is invalid. Use Name: value.');
    headers[line.slice(0, index).trim()] = line.slice(index + 1).trim();
  }
  return headers;
}

function readCookies() {
  return (byId('auth-cookies')?.value || '').split('\n').filter((line) => line.trim()).map((line) => {
    const index = line.indexOf('=');
    if (index < 1) throw new Error('A cookie line is invalid. Use name=value.');
    return {name: line.slice(0, index).trim(), value: line.slice(index + 1).trim()};
  });
}

function authenticationPayload() {
  const mode = authMode.value;
  if (mode === 'basic') return {mode, username: byId('auth-username').value, password: byId('auth-password').value};
  if (mode === 'bearer') return {mode, token: byId('auth-token').value};
  if (mode === 'headers') return {mode, headers: readHeaders()};
  if (mode === 'cookies') return {mode, cookies: readCookies()};
  if (mode === 'storage_state') {
    const profile = byId('auth-profile')?.value;
    if (!profile) throw new Error('Choose a valid mounted SSO profile, or select No authentication for a public website. Your desktop browser session is separate from the validator browser.');
    return {mode, storage_profile: profile};
  }
  return {mode: 'none'};
}

function clearTransientCredentials() {
  ['auth-password','auth-token','auth-headers','auth-cookies'].forEach((id) => {
    const input = byId(id);
    if (input) input.value = '';
  });
}

function routeDisplay(item) {
  try {
    const parsed = new URL(item.url);
    return {host:item.host || item.hostname || parsed.host, path:item.display_path || item.route_display_path || `${parsed.pathname}${parsed.search}${parsed.hash}` || '/'};
  } catch (_) { return {host:'', path:item.url}; }
}

function compareValues(left, right, numeric) {
  if (numeric) return Number(left ?? -1) - Number(right ?? -1);
  return String(left ?? '').localeCompare(String(right ?? ''), undefined, {numeric:true, sensitivity:'base'});
}

function updateAriaSort(selector, state, attribute) {
  document.querySelectorAll(selector).forEach((button) => {
    const active = button.dataset[attribute] === state.key;
    button.closest('th').setAttribute('aria-sort', active ? (state.direction === 1 ? 'ascending' : 'descending') : 'none');
  });
}

const PAGE_OUTCOMES = {
  PASSED:       {label:'Passed', filter:'PASS', tone:'good'},
  WARNING:      {label:'Warnings', filter:'PASS_WITH_WARNINGS', tone:'warning'},
  FAILED:       {label:'Failed', filter:'failure', tone:'bad'},
  BLOCKED:      {label:'Blocked', filter:'blocked', tone:'warning'},
  UNVERIFIED:   {label:'Unverified', filter:'unverified', tone:'muted'},
  OUT_OF_SCOPE: {label:'Out of scope', filter:'out-of-scope', tone:'muted'},
};
const pageOutcomeFilters = new Set(Object.values(PAGE_OUTCOMES).map(({filter}) => filter));

function clearRouteDrilldown() {
  routeStateFilter = '';
  activeDrilldown = 'all';
  document.querySelectorAll('.state-filter.active,.metric.selected').forEach((button) => button.classList.remove('active', 'selected'));
}

function renderPageOutcomes(report) {
  const group = byId('page-outcomes');
  const counts = report.summary.page_outcomes;
  const inventory = report.route_inventory || report.results || [];
  group.hidden = !counts || !inventory.length;
  byId('page-results').hidden = Boolean(report.start_page && !inventory.length);
  for (const value of ['blocked', 'unverified']) {
    byId('result-filter').querySelector(`option[value="${value}"]`).hidden = group.hidden;
  }
  group.replaceChildren();
  if (group.hidden) return;
  for (const [code, {label,filter,tone}] of Object.entries({ALL:{label:'All',filter:'all',tone:'info'}, ...PAGE_OUTCOMES})) {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.pageOutcome = code;
    button.dataset.filter = filter;
    button.setAttribute('aria-controls','result-list');
    const count = code === 'ALL' ? inventory.length : counts[code] || 0;
    button.innerHTML = `<span class="chip chip-${tone}">${escapeHtml(count)}</span> ${label}`;
    button.addEventListener('click', () => {
      clearRouteDrilldown();
      byId('result-search').value = '';
      byId('navigation-filter').value = 'all';
      byId('result-filter').value = filter;
      renderRows();
    });
    group.append(button);
  }
}

function pageReason(item) {
  const reasons = {
    NOT_TESTED_MAX_ROUTES:'Page limit reached', SKIPPED_MAX_DEPTH:'Depth limit reached',
    SKIPPED_MAX_NAVIGATION_ACTIONS:'Navigation action limit reached',
    NOT_TESTED_TIMEOUT:'Scan timed out', NOT_TESTED_CANCELLED:'Scan cancelled',
    VALIDATION_SKIPPED_OUT_OF_SCOPE:'Outside the approved hosts',
    CHALLENGE_REQUIRED:'Browser challenge', ACCESS_RESTRICTED:'Access restricted',
    AUTHORIZATION_DENIED:'Permission denied', AUTH_REQUIRED:'Sign-in required',
    RESOURCE_SKIPPED:'A resource could not be checked', SECURITY_RECOMMENDATION:'Review security headers',
    HTTP_ERROR:'HTTP error', API_SERVER_ERROR:'API server error', TLS_ERROR:'TLS verification failed',
    BLANK_PAGE:'The page is blank', SOFT_404:'The page says it was not found',
    PAGE_SCRIPT_ERROR:'Uncaught script error', NON_CRITICAL_RESOURCE_FAILURE:'A resource failed to load',
  };
  const code = item.page_outcome_reason || item.classification;
  // Describe the reason the verdict names, not whichever finding happens to be first.
  const named = (item.failure_details || []).find((detail) => detail.type === code)?.message
    || (item.warning_reasons || []).find((reason) => reason.code === code || reason.evidence?.original_code === code)?.description;
  const description = item.page_outcome === 'WARNING' || named ? named
    : item.failure_reason || item.warning_reasons?.[0]?.description;
  if (description && description !== code) return description;
  return reasons[code] || String(code || '').replaceAll('_',' ').toLowerCase();
}

function pageStatusMarkup(item) {
  const outcome = PAGE_OUTCOMES[item.page_outcome];
  if (!outcome) {
    const failure = item.failure_reason ? `<small class="failure-reason"><b>${escapeHtml(item.failure_dimension || 'VALIDATION')}</b>${escapeHtml(item.failure_reason)}</small>` : '';
    return `<span class="outcome-badge ${statusClass(item.classification)}">${escapeHtml(item.classification)}</span>${failure}`;
  }
  const code = item.page_outcome_reason || item.classification;
  const detail = item.page_outcome === 'PASSED' ? '' : `<small class="page-reason">${escapeHtml(pageReason(item))}</small>`;
  return `<span class="outcome-badge chip chip-${outcome.tone}" title="${escapeHtml(code)}">${outcome.label}</span>${detail}`;
}

function hasTestedPageVerdict(item) {
  return ['PASSED', 'WARNING'].includes(item.page_outcome)
    || (item.page_outcome === 'FAILED' && (item.status != null || item.application_ready === true));
}

function matchesOutcome(item, filter) {
  if (filter === 'all') return true;
  if (item.page_outcome && pageOutcomeFilters.has(filter)) {
    return PAGE_OUTCOMES[item.page_outcome]?.filter === filter;
  }
  if (filter === 'failure') return failureOutcomes.has(item.classification) || item.page_load_status === 'FAILED_TO_LOAD';
  if (filter === 'auth') return authOutcomes.has(item.classification);
  if (filter === 'access') return accessOutcomes.has(item.classification);
  if (filter === 'not-tested' && item.page_outcome) return !['OUT_OF_SCOPE','BLOCKED'].includes(item.page_outcome) && !hasTestedPageVerdict(item);
  if (filter === 'not-tested') return item.validation_status === 'NOT_TESTED' || item.page_load_status === 'NOT_TESTED';
  if (filter === 'out-of-scope') return item.route_state === 'SKIPPED_OUT_OF_SCOPE';
  if (filter === 'no-change') return item.route_state === 'NO_OBSERVABLE_CHANGE';
  return item.classification === filter;
}

function matchesDrilldown(item) {
  if (['all','discovered'].includes(activeDrilldown)) return true;
  if (activeDrilldown === 'validated' && item.page_outcome) return hasTestedPageVerdict(item);
  if (activeDrilldown === 'healthy' && item.page_outcome) return item.page_outcome === 'PASSED';
  if (activeDrilldown === 'warnings' && item.page_outcome) return item.page_outcome === 'WARNING';
  if (activeDrilldown === 'validated') return item.validation_status !== 'NOT_TESTED' && item.page_load_status !== 'NOT_TESTED' && item.classification !== 'SKIPPED';
  if (activeDrilldown === 'healthy') return passOutcomes.has(item.classification);
  if (activeDrilldown === 'warnings') return item.classification === 'PASS_WITH_WARNINGS';
  if (activeDrilldown === 'out-of-scope') return item.route_state === 'SKIPPED_OUT_OF_SCOPE';
  if (activeDrilldown === 'failed') return matchesOutcome(item, 'failure');
  if (activeDrilldown === 'auth') return authOutcomes.has(item.classification);
  if (activeDrilldown === 'access') return accessOutcomes.has(item.classification);
  if (activeDrilldown === 'not-tested') return matchesOutcome(item, 'not-tested');
  if (activeDrilldown === 'api-failures') return Number(item.api_failures || 0) > 0;
  if (activeDrilldown === 'resource-failures') return Number(item.resource_failure_count || 0) > 0;
  if (activeDrilldown === 'console') return (item.console_errors?.length || 0) + (item.page_errors?.length || 0) > 0;
  if (activeDrilldown === 'slow') return Boolean(item.slow);
  if (activeDrilldown === 'read-only') return Number(item.read_only_blocks || 0) > 0;
  if (activeDrilldown === 'security') return item.security_headers_status === 'WARNING';
  return true;
}

function findingsMarkup(item) {
  if (!item.finding_details?.length) return '<p class="empty-detail">No findings for this route.</p>';
  return `<ul class="finding-list">${item.finding_details.map((finding) => `<li class="severity-${statusClass(finding.severity)}"><strong>${escapeHtml(finding.type)}</strong><span>${escapeHtml(finding.message)}</span>${finding.resource ? `<code>${escapeHtml(finding.resource)}</code>` : ''}${finding.count > 1 ? `<em>×${escapeHtml(finding.count)}</em>` : ''}</li>`).join('')}</ul>`;
}

function detailSection(title, value) {
  if (value === undefined || value === null || (Array.isArray(value) && !value.length)) return '';
  return `<details class="technical-detail"><summary>${escapeHtml(title)}</summary><pre>${escapeHtml(JSON.stringify(value, null, 2))}</pre></details>`;
}

// Diagnostics are selected from the server-sanitized report only. Never read
// credential form inputs, browser storage, or an arbitrary full route object.
function routeDiagnostics(item) {
  return {
    overview: {route_name:item.route_name || item.route_label,page_outcome:item.page_outcome,page_outcome_reason:item.page_outcome_reason,classification:item.classification,route_state:item.route_state,navigation_outcome:item.navigation_outcome,timeout_diagnostics:item.timeout_diagnostics,validation_status:item.validation_status,application_ready:item.application_ready,application_readiness:item.application_readiness,access_status:item.access_status,coverage_detail:item.coverage_detail,warning_reasons:routeWarnings(item),finding_details:item.finding_details},
    page_load: {status:item.page_load_status,http_status:item.http_status_display ?? item.status ?? null,render_status:item.render_status,failure_dimension:item.failure_dimension,failure_reason:item.failure_reason},
    navigation: {requested_url:item.requested_url,discovered_url:item.discovered_url,final_url:item.final_url,redirects:item.redirects,type:item.navigation_type,status:item.navigation_status,identity:{route_id:item.route_id,view_type:item.view_type,parent_route_id:item.parent_route_id,parent_route_name:item.parent_route_name,navigation_hierarchy:item.navigation_hierarchy,canonical_route:item.canonical_route,display_path:item.display_path,origin:item.origin,host:item.host,pathname:item.pathname,query_sanitized:item.query_sanitized,fragment:item.fragment,spa_route:item.spa_route,route_name:item.route_name,route_name_source:item.route_name_source,route_name_confidence:item.route_name_confidence,discovery_sources:item.discovery_sources,duplicate_discovery_count:item.duplicate_discovery_count,depth:item.depth}},
    authentication: {status:item.authentication_status,stage:item.authentication_stage,observation:item.authentication_observation || item.auth_observation},
    apis: {status:item.api_status,coverage:item.api_coverage,observed:item.apis_observed,application_observed:item.application_apis_observed,blocked:item.blocked_api_attempts,failures:item.api_failures,requests:item.api_requests,read_only_status:item.read_only_status,read_only_blocks:item.read_only_blocks},
    resources: {status:item.resource_status,failures:item.resource_failure_count,observations:item.resources,failed_resources:item.failed_resources,frames:item.frames,external_links:item.external_links},
    console: {status:item.console_status,messages:item.console_errors,page_errors:item.page_errors},
    tls: {status:item.tls_status,basis:item.tls_basis},
    security_headers: {status:item.security_headers_status,findings:item.security_headers},
    performance: {application_navigation_ms:item.application_navigation_ms ?? item.navigation_ms,application_settle_ms:item.application_settle_ms,validator_overhead_ms:item.validator_overhead_ms,validator_observation_ms:item.validator_observation_ms,total_validation_ms:item.total_validation_ms,application_load_ms:item.application_load_ms,render_health:item.render_health,timings:item.timings},
  };
}

function inspectSection(title, value) {
  const entries = Object.entries(value || {}).filter(([,entry]) => entry !== undefined);
  const content = entries.length ? `<dl>${entries.map(([key,entry]) => `<div><dt>${escapeHtml(key.replaceAll('_', ' '))}</dt><dd>${entry !== null && typeof entry === 'object' ? `<pre>${escapeHtml(JSON.stringify(entry, null, 2))}</pre>` : escapeHtml(entry ?? 'Not recorded')}</dd></div>`).join('')}</dl>` : '<p class="empty-detail">No observations recorded.</p>';
  return `<section class="inspect-section"><h4>${escapeHtml(title)}</h4>${content}</section>`;
}

function showRouteInspector(item, trigger) {
  closeRouteInspector(false);
  inspectedRoute = routeDiagnostics(item);
  inspectTrigger = trigger;
  trigger.setAttribute('aria-expanded', 'true');
  const panel = byId('route-inspector');
  const title = item.route_name || item.route_label || item.display_path || 'Route';
  byId('route-inspector-title').textContent = `Inspect: ${title}`;
  byId('route-inspector-content').innerHTML = [
    inspectSection('1. Overview', inspectedRoute.overview),
    inspectSection('2. Page load', inspectedRoute.page_load),
    inspectSection('3. Navigation', inspectedRoute.navigation),
    inspectSection('4. Authentication', inspectedRoute.authentication),
    inspectSection('5. APIs', inspectedRoute.apis),
    inspectSection('6. Resources', inspectedRoute.resources),
    inspectSection('7. Console', inspectedRoute.console),
    inspectSection('8. TLS', inspectedRoute.tls),
    inspectSection('9. Security headers', inspectedRoute.security_headers),
    inspectSection('Performance', inspectedRoute.performance),
    `<details class="inspect-raw"><summary>10. Raw sanitized diagnostics</summary><pre>${escapeHtml(JSON.stringify(inspectedRoute, null, 2))}</pre></details>`,
  ].join('');
  panel.hidden = false;
  panelSizes['route-inspector'].apply();
  if (byId('route-results-dialog').open) toggleInspectorFullscreen();
  byId('route-inspector-content').scrollTop = 0;
  panel.scrollIntoView({block:'nearest'});
  byId('route-inspector-close').focus({preventScroll:true});
}

function closeRouteInspector(restoreFocus = true) {
  const panel = byId('route-inspector');
  const dialog = byId('route-inspector-dialog');
  if (dialog.open) dialog.close();
  byId('route-inspector-host').append(panel);
  panel.hidden = true;
  byId('route-inspector-fullscreen').textContent = 'Full screen';
  inspectTrigger?.setAttribute('aria-expanded', 'false');
  if (restoreFocus && inspectTrigger?.isConnected) inspectTrigger.focus({preventScroll:true});
  inspectTrigger = null;
  inspectedRoute = null;
  byId('route-inspector-content').replaceChildren();
}

function toggleInspectorFullscreen() {
  const dialog = byId('route-inspector-dialog');
  const panel = byId('route-inspector');
  if (dialog.open) {
    dialog.close();
    byId('route-inspector-host').append(panel);
    byId('route-inspector-fullscreen').textContent = 'Full screen';
  } else {
    dialog.append(panel);
    dialog.showModal();
    byId('route-inspector-fullscreen').textContent = 'Exit full screen';
  }
  panelSizes['route-inspector'].apply();
  byId('route-inspector-fullscreen').focus({preventScroll:true});
}

function downloadDiagnostics(value, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], {type:'application/json'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function routeWarnings(item) {
  if (item.page_outcome === 'WARNING' && !item.warning_reasons?.length && item.page_outcome_reason) {
    // Inherited security-header recommendations and skipped resources may
    // have a warning on this view without a second finding on the document.
    return [{code:item.page_outcome_reason, description:pageReason(item), severity:'WARNING'}];
  }
  if (item.classification === 'PASS') return [];
  if (Array.isArray(item.warning_reasons)) return item.warning_reasons;
  // Compatibility for saved reports generated before structured warning reasons.
  return (item.finding_details || [])
    .filter((finding) => !['ERROR','CRITICAL','FAIL'].includes(String(finding.severity || '').toUpperCase()))
    .map((finding) => ({code:finding.type,description:finding.message,severity:finding.severity,affected_component:finding.resource || 'ROUTE',evidence:undefined}));
}

function warningReasonsMarkup(item) {
  const warnings = routeWarnings(item);
  if (!warnings.length) return '<p class="empty-detail">No non-blocking warning reasons were recorded.</p>';
  return `<ul class="finding-list warning-reasons">${warnings.map((warning) => `<li><strong>${escapeHtml(warning.code || 'OTHER_NON_BLOCKING_WARNING')}</strong><span>${escapeHtml(warning.description || warning.message || 'Non-blocking warning')}</span><small>${escapeHtml(warning.severity || 'WARNING')} · ${escapeHtml(warning.affected_component || 'ROUTE')}</small>${warning.threshold != null ? `<small>Configured threshold: ${escapeHtml(typeof warning.threshold === 'object' ? `${warning.threshold.value ?? 'N/A'} ${warning.threshold.unit || ''}` : warning.threshold)}</small>` : ''}${warning.evidence != null ? detailSection('Safe evidence', warning.evidence) : ''}</li>`).join('')}</ul>`;
}

function showRouteWarnings(item) {
  byId('evidence-title').textContent = `Warnings (${routeWarnings(item).length}): ${item.display_path || routeDisplay(item).path}`;
  byId('evidence-content').innerHTML = `<p class="warning-health-note">Non-blocking warnings: this route remains healthy.</p>${warningReasonsMarkup(item)}`;
  byId('evidence-panel').hidden = false;
  scrollAndFocus(byId('evidence-panel'));
}

function routeDiscoverySources(item) {
  const sources = (item.discovery_sources || []).map((source) => typeof source === 'string' ? source : source.source || source.type || '');
  return [...new Set([...sources,item.route_source].filter(Boolean))].join(', ') || 'Not recorded';
}

function renderRows() {
  if (!lastReport) return;
  const query = byId('result-search').value.trim().toLowerCase();
  const filter = byId('result-filter').value;
  const navigationFilter = byId('navigation-filter').value;
  byId('page-outcomes').querySelectorAll('button').forEach((button) => {
    button.setAttribute('aria-pressed', String(button.dataset.filter === filter && !routeStateFilter && activeDrilldown === 'all'));
  });
  let rows = [...(lastReport.route_inventory || lastReport.results || [])].map((item) => ({...item, warning_findings:routeWarnings(item).length, console_count:(item.console_errors?.length || 0) + (item.page_errors?.length || 0)})).filter((item) => {
    const haystack = [item.url,item.requested_url,item.final_url,item.route_name,item.display_path,item.document_title || item.title,
      item.navigation_label || item.route_label,...(item.navigation_hierarchy || []),routeDiscoverySources(item),
      item.status,item.http_status_display,item.classification,item.page_outcome,item.page_outcome_reason,
      item.page_outcome_reason?.replaceAll('_',' '),item.failure_reason,query && pageReason(item)].join(' ').toLowerCase();
    return (!query || haystack.includes(query)) && matchesOutcome(item, filter) && matchesDrilldown(item) && (navigationFilter === 'all' || item.navigation_type === navigationFilter || item.navigation_outcome === navigationFilter)
      && (!routeStateFilter || item.route_state === routeStateFilter);
  });
  rows.sort((left, right) => {
    const key = routeSort.key;
    const leftValue = routeSortValue(left, key);
    const rightValue = routeSortValue(right, key);
    return compareValues(leftValue, rightValue, numericRouteKeys.has(key)) * routeSort.direction;
  });
  updateAriaSort('[data-sort]', routeSort, 'sort');
  rows = paginateTable('route', rows);
  closeRouteInspector(false);
  byId('result-list').innerHTML = rows.map((item) => {
    const route = routeDisplay(item);
    const requested = item.requested_url && item.final_url && item.requested_url !== item.final_url
      ? `<small class="requested-url">Requested ${escapeHtml(item.requested_url)}</small>` : '';
    const hierarchy = item.navigation_hierarchy?.length ? item.navigation_hierarchy.join(' › ') : [item.parent_route_name,item.route_name || item.route_label].filter(Boolean).join(' › ');
    const dimension = (value) => `<span class="dimension-state ${statusClass(value)}">${escapeHtml(value || 'NOT_TESTED')}</span>`;
    return `<tr class="route-row outcome-${statusClass(item.classification)}"><td>${pageStatusMarkup(item)}</td><td class="route-name-cell"><strong>${escapeHtml(item.route_name || item.route_label || 'Unnamed route')}</strong><small>${escapeHtml(item.route_name_source || 'FALLBACK')}</small></td><td class="route-cell"><span>${escapeHtml(item.origin || route.host)}</span><code>${escapeHtml(route.path)}</code>${requested}</td><td class="navigation-cell">${outcomeChip(item)}<small>${escapeHtml(item.navigation_type || 'DOCUMENT_NAVIGATION')}</small></td><td><strong class="http-status">${escapeHtml(item.http_status_display ?? item.status ?? 'N/A')}</strong></td><td><span class="time-value ${item.slow ? 'slow' : ''}">${escapeHtml(item.load_ms ?? '—')} ms</span></td><td>${dimension(item.api_status)}</td><td>${dimension(item.resource_status)}</td><td>${dimension(item.console_status)}</td><td>${dimension(item.authentication_status)}</td><td>${dimension(item.tls_status)}</td><td><strong>${escapeHtml(item.warning_findings || 0)}</strong></td><td><button type="button" class="secondary route-inspect" aria-expanded="false" aria-controls="route-inspector" aria-label="Inspect ${escapeHtml(item.route_name || item.display_path || 'route')}">Inspect</button></td><td class="route-hierarchy-cell">${escapeHtml(hierarchy || 'Not recorded')}${item.parent_route_name ? `<small>Parent: ${escapeHtml(item.parent_route_name)}</small>` : ''}<small>${escapeHtml(item.spa_route || item.route_id || '')}</small></td><td class="route-discovery-cell">${escapeHtml(routeDiscoverySources(item))}</td><td class="route-state-cell">${stateChip(item.route_state)}</td></tr>`;
  }).join('') || `<tr><td colspan="${tableColumns.route.length}" class="empty-table">No routes match this filter.</td></tr>`;
  byId('result-list').querySelectorAll('.route-row').forEach((row, index) => {
    const item = rows[index];
    if (accessOutcomes.has(item.classification) && !item.page_outcome) {
      const explanation = document.createElement('small');
      explanation.className = 'warning-summary coverage-limitation';
      explanation.textContent = item.coverage_detail || 'Application coverage is limited by an access restriction or challenge; its cause was not established.';
      row.firstElementChild.append(explanation);
    }
    const inspect = row.querySelector('.route-inspect');
    inspect.addEventListener('click', () => showRouteInspector(item, inspect));
    const warnings = routeWarnings(item);
    if (!Number(item.warning_findings || 0)) return;
    const cell = row.children[11];
    const button = document.createElement('button');
    button.type = 'button'; button.className = 'warning-count';
    button.textContent = item.warning_findings;
    button.setAttribute('aria-label', `Show ${item.warning_findings} warnings for ${item.route_name || item.display_path || 'route'}`);
    const warningDescription = warnings.map((warning) => warning.description || warning.message || warning.code).join('\n');
    button.title = warningDescription;
    button.addEventListener('click', () => showRouteWarnings(item));
    cell.replaceChildren(button);
    const summary = document.createElement('small');
    summary.className = 'warning-summary';
    summary.textContent = [...new Set(warnings.map((warning) => String(warning.code || 'WARNING').toLowerCase().replaceAll('_', ' ')))].join(', ');
    summary.title = warningDescription;
    cell.append(summary);
    if (item.page_outcome === 'WARNING' || (!item.page_outcome && item.classification === 'PASS_WITH_WARNINGS')) {
      const badge = row.querySelector('.outcome-badge');
      badge.tabIndex = 0; badge.setAttribute('role', 'button');
      // Site-wide security header advice is listed in the details, not counted as a page problem.
      const pageWarnings = item.page_outcome ? warnings.filter((warning) => warning.code !== 'SECURITY_RECOMMENDATION') : warnings;
      badge.textContent = item.page_outcome ? `Warnings (${pageWarnings.length || warnings.length})` : `PASS WITH WARNINGS (${warnings.length})`;
      badge.title = warningDescription;
      badge.addEventListener('click', () => showRouteWarnings(item));
      badge.addEventListener('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); showRouteWarnings(item); } });
    }
  });
  refreshScrollSync();
}

function updateApiRouteFilter(inventory) {
  const select = byId('api-route-filter');
  if (!select) return;
  const current = select.value;
  const routes = [...new Set(inventory.flatMap((item) => item.routes_using_endpoint || []))].sort();
  select.innerHTML = `<option value="all">All routes</option>${routes.map((route) => `<option value="${escapeHtml(route)}">${escapeHtml(route)}</option>`).join('')}`;
  if (routes.includes(current)) select.value = current;
}

function updateApiMethodFilter(inventory) {
  const select = byId('api-method-filter');
  const current = select.value;
  const methods = [...new Set(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS',...inventory.map((item) => item.method).filter(Boolean)])].sort();
  select.innerHTML = `<option value="all">All methods</option>${methods.map((method) => `<option value="${escapeHtml(method)}">${escapeHtml(method)}</option>`).join('')}`;
  if (methods.includes(current)) select.value = current;
}

function apiDisplayPolicies(item) {
  // Reports retain legacy internal names for compatibility. Normalize only the
  // presentation/filter boundary; this does not grant any request approval.
  const aliases = {APPROVED_READ_POST:'APPROVED_READ_ONLY',APPROVED_READ_REQUEST:'APPROVED_READ_ONLY',BLOCKED_MUTATION:'READ_ONLY_BLOCKED',READ_ONLY_BLOCK:'READ_ONLY_BLOCKED'};
  const names = [...(Array.isArray(item.policy_classifications) ? item.policy_classifications : []),...(Array.isArray(item.policies) ? item.policies : []),...Object.keys(item.classification_counts || {})];
  return [...new Set(names.filter((name) => typeof name === 'string').map((name) => aliases[name] || name))].sort();
}

function apiLifecycle(item) {
  return item.observation_status || item.observation_outcome || (item.health === 'DEGRADED' ? 'WARNING' : item.health) || 'OBSERVED';
}

function apiValidationReason(item) {
  return item.validation_reason || (item.validation_reasons || []).map((reason) => typeof reason === 'string' ? reason : reason.message || reason.code).filter(Boolean).join(' ') || 'No validation reason recorded in this report.';
}

function apiHasHttpResponse(item) {
  // Older reports may contain response-class counters without individual codes.
  return Number(item.responded_calls || 0) > 0
    || ['status_2xx','status_3xx','status_4xx','status_5xx'].some((key) => Number(item[key] || 0) > 0)
    || Object.values(item.response_status_counts || {}).some((count) => Number(count) > 0);
}

function apiFailureTypes(item) {
  if (Array.isArray(item.failure_types)) return item.failure_types;
  // Preserve older reports without inferring transport failure from a policy abort.
  const types = [];
  if (Number(item.status_4xx || 0)) types.push('HTTP_4XX');
  if (Number(item.status_5xx || 0)) types.push('HTTP_5XX');
  if (Number(item.network_failures || 0)) types.push('NETWORK_FAILURE');
  if (Number(item.response_body_failures || 0)) types.push('RESPONSE_BODY_FAILURE');
  if (Number(item.blocked_count || item.blocked_calls || 0)) types.push('POLICY_BLOCKED');
  if (Number(item.canceled_calls || 0)) types.push('CANCELED');
  if (Number(item.incomplete_calls || 0)) types.push('INCOMPLETE');
  return types;
}

function apiOccurrenceEvidence(item) {
  // The report stream is already sanitized by the server. Select metadata
  // explicitly so future request fields never expose headers or payloads here.
  const code = value => typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,79}$/.test(value) ? value : null;
  const flag = value => typeof value === 'boolean' ? value : null;
  const host = value => typeof value === 'string' && /^[a-z0-9.:-]{1,253}$/i.test(value) ? value : null;
  const identifier = (value, prefix) => typeof value === 'string' && new RegExp(`^${prefix}-[0-9]+$`).test(value) ? value : null;
  const path = value => typeof value === 'string' ? value.split(/[?#]/, 1)[0] : '';
  const route = value => {
    if (typeof value !== 'string') return null;
    if (/^UI_VIEW_[a-f0-9]{24}$/.test(value)) return value;
    try {
      const relative = value.startsWith('/');
      const parsed = new URL(value, relative ? 'https://route.invalid' : undefined);
      if (!['http:', 'https:'].includes(parsed.protocol)) return null;
      const fragment = /^#!?\//.test(parsed.hash) ? parsed.hash.split('?', 1)[0] : '';
      return `${relative ? '' : parsed.origin}${parsed.pathname}${fragment}`;
    } catch (_) { return null; }
  };
  return (lastReport?.api_request_occurrences || []).filter(event =>
    String(event.method || '').toUpperCase() === String(item.method || '').toUpperCase()
    && String(event.host || '').toLowerCase() === String(item.host || '').toLowerCase()
    && path(event.endpoint) === path(item.endpoint)
  ).map(event => ({
    request_id:identifier(event.request_id, 'request'),
    route_activation_id:identifier(event.route_activation_id, 'activation'),
    initiating_route:route(event.initiating_route),
    source_page_id:identifier(event.source_page_id, 'page'),
    source_frame_id:identifier(event.source_frame_id, 'frame'),
    phase:code(event.phase), traffic_role:code(event.traffic_role || event.traffic_category),
    policy_decision:code(event.policy_decision), policy_classification:code(event.policy_classification),
    policy_reason:code(event.policy_reason), block_reason:code(event.block_reason),
    ...(event.authentication_diagnostic && typeof event.authentication_diagnostic === 'object' ? {
      authentication_diagnostic:{
        reason:code(event.authentication_diagnostic.reason), protocol:code(event.authentication_diagnostic.protocol),
        source_host:host(event.authentication_diagnostic.source_host), destination_host:host(event.authentication_diagnostic.destination_host),
        source_approved:flag(event.authentication_diagnostic.source_approved), destination_approved:flag(event.authentication_diagnostic.destination_approved),
        flow_active:flag(event.authentication_diagnostic.flow_active), affects_authentication:flag(event.authentication_diagnostic.affects_authentication),
        policy_reason:code(event.authentication_diagnostic.policy_reason),
      },
    } : {}),
    blocked_by_validator:flag(event.blocked_by_validator),
    request_dispatched:flag(event.request_dispatched),
    request_failed:flag(event.request_failed), request_canceled:flag(event.request_canceled),
    response_seen:flag(event.response_seen),
    response_status:Number.isInteger(event.response_status ?? event.status)
      && (event.response_status ?? event.status) >= 100 && (event.response_status ?? event.status) < 600
      ? (event.response_status ?? event.status) : null,
    response_completed:flag(event.response_completed),
    lifecycle_status:code(event.lifecycle_status), failure_category:code(event.failure_category),
    incomplete_reason:['RESPONSE_BODY_NOT_COMPLETED','NO_RESPONSE_BEFORE_SCAN_END','NOT_DISPATCHED_BEFORE_SCAN_END'].includes(event.incomplete_reason) ? event.incomplete_reason : null,
    // Browser error codes explain DNS/TLS/timeout failures without copying a
    // free-form error that could contain a URL or other request contents.
    transport_error_code:typeof event.error === 'string' ? event.error.match(/\b(?:net::ERR_[A-Z0-9_]+|NS_ERROR_[A-Z0-9_]+)\b/)?.[0] || null : null,
    observed_at:typeof event.observed_at === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(event.observed_at) ? event.observed_at : null,
    duration_ms:typeof event.duration_ms === 'number' && Number.isFinite(event.duration_ms) && event.duration_ms >= 0 ? event.duration_ms : null,
  }));
}

function updateApiEvidenceFilters(inventory) {
  const lifecycle = byId('api-lifecycle-filter');
  const selectedLifecycle = lifecycle.value;
  const lifecycles = [...new Set(inventory.map(apiLifecycle))].sort();
  lifecycle.innerHTML = `<option value="all">All lifecycle states</option><option value="NOT_ACTIVELY_TESTED">Not actively tested</option>${lifecycles.map((state) => `<option value="${escapeHtml(state)}">${escapeHtml(state)}</option>`).join('')}`;
  if (selectedLifecycle === 'NOT_ACTIVELY_TESTED' || lifecycles.includes(selectedLifecycle)) lifecycle.value = selectedLifecycle;
  const response = byId('api-response-filter');
  const selectedResponse = response.value;
  const codes = [...new Set(inventory.flatMap((item) => Object.keys(item.response_status_counts || {})))].sort((left,right) => Number(left) - Number(right));
  response.innerHTML = `<option value="all">All HTTP responses</option><option value="none">No HTTP response</option>${codes.map((code) => `<option value="${escapeHtml(code)}">HTTP ${escapeHtml(code)}</option>`).join('')}`;
  if (selectedResponse === 'none' || codes.includes(selectedResponse)) response.value = selectedResponse;
}

function renderApiInventory() {
  const inventory = lastReport?.api_inventory || [];
  const posts = lastReport?.summary?.post_summary || {};
  [['observed_calls','Observed POST'],['approved_read_only_calls','Approved read-only POST'],['executed_approved_calls','Executed approved POST']].forEach(([key,label]) => {
    const value = Number.isFinite(posts[key]) ? posts[key] : 'Not recorded';
    byId(`post-summary-${key}`).textContent = String(value);
    byId(`post-summary-${key}`).setAttribute('aria-label', `${label}: ${value}`);
  });
  const diagnostics = lastReport?.summary?.post_diagnostics || {};
  apiLifecycleSummaryFields.forEach(([key,label]) => {
    const value = Number.isFinite(lastReport?.summary?.[key]) ? lastReport.summary[key] : 'Not recorded';
    byId(`api-lifecycle-${key}`).textContent = String(value);
    byId(`api-lifecycle-${key}`).setAttribute('aria-label', `${label}: ${value}`);
  });
  postDiagnosticFields.forEach(([key,label]) => {
    const value = Number.isFinite(diagnostics[key]) ? diagnostics[key] : 'Not recorded';
    byId(`post-diagnostic-${key}`).textContent = String(value);
    byId(`post-diagnostic-${key}`).setAttribute('aria-label', `${label}: ${value}`);
  });
  const roleFilter = byId('api-role-filter');
  const previousRole = roleFilter.value;
  const roles = [...new Set(['APPLICATION_API',...inventory.map((item) => item.traffic_role || 'UNCLASSIFIED')])].sort();
  roleFilter.innerHTML = `<option value="all">All traffic</option>${roles.map((role) => `<option value="${escapeHtml(role)}">${escapeHtml(role)}</option>`).join('')}`;
  if (roles.includes(previousRole)) roleFilter.value = previousRole;
  updateApiEvidenceFilters(inventory);
  const search = byId('api-search').value.trim().toLowerCase();
  const method = byId('api-method-filter').value;
  const health = byId('api-status-filter').value;
  const policy = byId('api-policy-filter').value;
  const trafficRole = roleFilter.value;
  const lifecycle = byId('api-lifecycle-filter').value;
  const response = byId('api-response-filter').value;
  const route = byId('api-route-filter')?.value || 'all';
  const failureType = byId('api-failure-type-filter').value;
  const failedOnly = apiFailureOnly || byId('api-failed-only').checked;
  let visible = inventory.filter((item) => {
    const outcome = item.observation_outcome || (item.health === 'DEGRADED' ? 'WARNING' : item.health);
    const policies = apiDisplayPolicies(item);
    const targetFailure = (item.target_failure_count ?? (Number(item.status_4xx || 0) + Number(item.status_5xx || 0) + Number(item.network_failures || 0) + Number(item.response_body_failures || 0))) > 0;
    return (!search || `${item.host} ${item.endpoint}`.toLowerCase().includes(search))
      && (method === 'all' || item.method === method)
      && (health === 'all' || outcome === health)
      && (trafficRole === 'all' || (item.traffic_role || 'UNCLASSIFIED') === trafficRole)
      && (lifecycle === 'all' || (lifecycle === 'NOT_ACTIVELY_TESTED' ? item.actively_tested !== true : apiLifecycle(item) === lifecycle))
      && (response === 'all' || (response === 'none' ? !apiHasHttpResponse(item) : Number(item.response_status_counts?.[response] || 0) > 0))
      && (policy === 'all' || (policy === 'blocked' ? Number(item.blocked_count || 0) > 0 : policy === 'approved-post' ? item.method === 'POST' && policies.includes('APPROVED_READ_ONLY') : policy === 'target-failures' ? targetFailure : Number(item.allowed_calls ?? item.calls ?? 0) > 0))
      && (route === 'all' || (item.routes_using_endpoint || []).includes(route))
      && (failureType === 'all' || apiFailureTypes(item).includes(failureType))
      && (!failedOnly || targetFailure);
  });
  visible.sort((left, right) => compareValues(apiSortValue(left, apiSort.key), apiSortValue(right, apiSort.key), numericApiKeys.has(apiSort.key)) * apiSort.direction);
  updateAriaSort('[data-api-sort]', apiSort, 'apiSort');
  byId('api-count').textContent = visible.length === inventory.length ? `${inventory.length} unique APIs observed` : `${visible.length} of ${inventory.length} unique APIs observed`;
  visible = paginateTable('api', visible);
  byId('api-list').innerHTML = visible.map((item, index) => {
    const outcome = item.observation_outcome || (item.health === 'DEGRADED' ? 'WARNING' : item.health);
    // The observation outcome distinguishes a blocked attempt from a sent
    // request that was canceled or remained incomplete. Legacy aggregate
    // health must not erase that execution evidence.
    const healthLabel = item.observation_status || outcome;
    const numbers = [item.calls,item.status_2xx,item.status_3xx,item.status_4xx,item.status_5xx,item.network_failures,item.route_count,item.allowed_calls ?? Math.max(0, Number(item.calls || 0) - Number(item.blocked_count || 0)),item.blocked_count || 0,item.application_bootstrap_phase_count || 0,item.authentication_phase_count || 0,item.route_validation_phase_count ?? item.validation_phase_count ?? 0,item.session_refresh_phase_count || 0,item.average_duration_ms ?? 'N/A',item.worst_duration_ms ?? 'N/A'];
    const policies = apiDisplayPolicies(item);
    const statusCodes = Object.entries(item.response_status_counts || {}).map(([status,count]) => `${status} (${count})`).join(', ') || 'N/A';
    const failureCount = item.failure_count ?? item.target_failure_count ?? (Number(item.status_4xx || 0) + Number(item.status_5xx || 0) + Number(item.network_failures || 0) + Number(item.response_body_failures || 0));
    const routeNames = (item.routes_using_endpoint || []).map((identity) => {
      const matched = (lastReport?.route_inventory || lastReport?.results || []).find((result) => [result.route_id,result.normalized_route_identity,result.canonical_route,result.url].includes(identity));
      return matched?.route_name || matched?.route_label || identity;
    }).join(', ') || 'Not attributed';
    return `<tr><td><strong>${escapeHtml(item.method)}</strong></td><td>${escapeHtml(item.host)}</td><td><button class="api-endpoint" type="button" data-api-index="${index}" title="${escapeHtml(item.endpoint)}">${escapeHtml(item.endpoint)}</button></td>${numbers.map((value) => `<td>${escapeHtml(value)}</td>`).join('')}<td><span class="dimension-state ${statusClass(outcome)}">${escapeHtml(healthLabel)}</span></td><td class="api-role-cell">${escapeHtml(item.traffic_role || 'UNCLASSIFIED')}</td><td class="api-policy-cell">${escapeHtml(policies.join(', ') || 'N/A')}</td><td class="api-response-status-cell">${escapeHtml(statusCodes)}</td><td class="api-failure-count-cell">${escapeHtml(failureCount)}</td><td class="api-associated-routes-cell">${escapeHtml(routeNames)}</td><td class="api-auth-class-cell">${escapeHtml((item.authentication_classifications || []).join(', ') || 'Not recorded')}</td><td class="api-post-class-cell">${escapeHtml((item.post_classifications || []).join(', ') || (item.method === 'POST' ? 'Not recorded' : 'N/A'))}</td><td class="api-validation-cell">${escapeHtml(item.validation_outcome || item.validation_status || 'NOT_RECORDED')}</td><td class="api-active-test-cell">${escapeHtml(item.active_validation_status || 'NOT_ACTIVELY_TESTED')}</td><td class="api-validation-reason-cell">${escapeHtml(apiValidationReason(item))}</td><td class="api-traffic-class-cell"><span class="chip chip-class">${escapeHtml(item.traffic_class || 'UNKNOWN')}</span></td></tr>`;
  }).join('') || `<tr><td colspan="${tableColumns.api.length}" class="empty-table">${method === 'POST' && !inventory.some((item) => item.method === 'POST') ? 'No POST requests were observed for this scan.' : failedOnly || policy === 'target-failures' ? 'No target API failures match these filters.' : 'No API requests match these filters.'}</td></tr>`;
  byId('api-list').querySelectorAll('[data-api-index]').forEach((button) => button.addEventListener('click', () => {
    const item = visible[Number(button.dataset.apiIndex)];
    showEvidence(`${item.method} ${item.host}${item.endpoint}`, item);
    byId('evidence-content').insertAdjacentHTML('afterbegin', inspectSection('Request lifecycle', {traffic_role:item.traffic_role || 'UNCLASSIFIED',traffic_roles:item.traffic_roles,observed:item.observed_calls ?? item.calls ?? null,allowed:item.allowed_calls ?? null,blocked:item.blocked_calls ?? item.blocked_count ?? null,sent:item.sent_calls ?? null,responded:item.responded_calls ?? null,completed:item.completed_calls ?? null,failed:item.failed_calls ?? null,canceled:item.canceled_calls ?? null,incomplete:item.incomplete_calls ?? null,validation_status:item.validation_status,validation_outcome:item.validation_outcome,active_validation_status:item.active_validation_status || 'NOT_ACTIVELY_TESTED',validation_basis:item.validation_basis,validation_reason:apiValidationReason(item),observation_status:item.observation_status || item.observation_outcome,post_classifications:item.post_classifications,authentication_classifications:item.authentication_classifications,response_status_counts:item.response_status_counts,block_reasons:item.block_reasons}));
    const occurrences = apiOccurrenceEvidence(item);
    byId('evidence-content').insertAdjacentHTML('beforeend', inspectSection('Request occurrences', occurrences.length ? {requests:occurrences} : {recorded:'No per-request occurrence evidence was recorded in this report.'}));
  }));
  refreshScrollSync();
}

function formatBytes(value) {
  if (value === undefined || value === null || !Number.isFinite(Number(value))) return 'N/A';
  if (Number(value) < 1024) return `${Number(value)} B`;
  if (Number(value) < 1048576) return `${(Number(value) / 1024).toFixed(1)} KiB`;
  return `${(Number(value) / 1048576).toFixed(2)} MiB`;
}

function resourceIsFailed(item) {
  return Boolean(item.failed || item.failure_category || item.failure) || Number(item.status || 0) >= 400;
}

function resourceObservationStatus(item) {
  if (item.blocked_by_validator) return 'POLICY_BLOCKED';
  if (Number(item.status || 0) >= 400) return `HTTP_${Math.floor(Number(item.status) / 100)}XX`;
  if (Array.isArray(item.failure_types) && item.failure_types.length) return item.failure_types.join(', ');
  if (resourceIsFailed(item)) return 'WARNING';
  return item.lifecycle_status === 'INCOMPLETE' ? 'INCOMPLETE' : 'OBSERVED';
}

function renderResourceDetails() {
  const details = lastReport?.resource_details || [];
  const filter = byId('resource-type-filter').value;
  const largeOnly = byId('resource-large-only').checked;
  const search = byId('resource-search').value.trim().toLowerCase();
  const route = byId('resource-route-filter').value;
  const status = byId('resource-status-filter').value;
  const failedOnly = byId('resource-failed-only').checked;
  const knownTypes = new Set(['image','script','stylesheet','font','xhr','fetch']);
  let visible = details.filter((item) => {
    const type = String(item.type || item.resource_type || '').toLowerCase();
    return (filter === 'all' || (filter === 'failed' ? resourceIsFailed(item) : filter === 'api' ? ['xhr','fetch'].includes(type) : filter === 'other' ? !knownTypes.has(type) : type === filter))
      && (!search || `${item.host} ${item.path || item.endpoint || ''} ${item.content_type || ''}`.toLowerCase().includes(search))
      && (route === 'all' || item.route === route)
      && (status === 'all' || (status === 'unknown' ? item.status == null : Math.floor(Number(item.status) / 100) === Number(status)))
      && (!failedOnly || resourceIsFailed(item))
      && (!largeOnly || Boolean(item.size_categories?.length));
  }).sort((left, right) => {
    const value = item => resourceSort.key === 'health' ? resourceObservationStatus(item) : item[resourceSort.key];
    return compareValues(value(left), value(right), numericResourceKeys.has(resourceSort.key)) * resourceSort.direction;
  });
  updateAriaSort('[data-resource-sort]', resourceSort, 'resourceSort');
  byId('resource-count').textContent = `${visible.length} of ${details.length} resource observations`;
  visible = paginateTable('resource', visible);
  byId('resource-list').innerHTML = visible.map((item) => `<tr><td>${escapeHtml(item.type || item.resource_type || 'OTHER')}</td><td>${escapeHtml(item.host || '')}</td><td class="resource-path" title="${escapeHtml(item.content_type || 'Content type unavailable')}"><code>${escapeHtml(item.path || item.endpoint || item.url || '')}</code></td><td>${escapeHtml(formatBytes(item.transfer_size_bytes))}</td><td>${escapeHtml(formatBytes(item.encoded_body_size_bytes))}</td><td>${escapeHtml(formatBytes(item.decoded_body_size_bytes))}</td><td>${escapeHtml(item.duration_ms == null ? 'N/A' : `${item.duration_ms} ms`)}</td><td class="resource-path">${escapeHtml(item.route || '')}</td><td>${escapeHtml(item.status ?? 'N/A')}</td><td title="${escapeHtml(item.warning_threshold_bytes == null ? 'No size warning' : `Configured threshold: ${formatBytes(item.warning_threshold_bytes)}`)}">${escapeHtml((item.size_categories || []).join(', ') || '—')}</td><td><span class="dimension-state ${resourceIsFailed(item) ? 'warning' : item.blocked_by_validator || item.lifecycle_status === 'INCOMPLETE' || item.lifecycle_status === 'CANCELED' ? 'not-tested' : 'pass'}" title="${escapeHtml(item.failure_reason || 'Passive browser observation')}">${escapeHtml(resourceObservationStatus(item))}</span></td></tr>`).join('') || '<tr><td colspan="11" class="empty-table">No observed resources match these filters.</td></tr>';
  refreshScrollSync();
}

function renderResourceSummary() {
  const details = lastReport?.resource_details || [];
  const summary = lastReport?.resource_summary || {};
  const routeSelect = byId('resource-route-filter');
  const currentRoute = routeSelect.value;
  const routes = [...new Set(details.map((item) => item.route).filter(Boolean))].sort();
  routeSelect.innerHTML = `<option value="all">All routes</option>${routes.map((route) => `<option value="${escapeHtml(route)}">${escapeHtml(route)}</option>`).join('')}`;
  if (routes.includes(currentRoute)) routeSelect.value = currentRoute;
  const measurable = details.filter((item) => item.transfer_size_bytes != null);
  const total = summary.total_transfer_size_bytes ?? (measurable.length ? measurable.reduce((sum,item) => sum + Number(item.transfer_size_bytes),0) : null);
  const cards = [
    ['Resources Observed',summary.resources_observed ?? details.length],
    ['Total Transfer',formatBytes(total)],
    ['Large Resources',summary.large_resources ?? details.filter((item) => item.size_categories?.length).length],
    ['Large Images',summary.large_images ?? details.filter((item) => item.size_categories?.includes('LARGE_IMAGE')).length],
    ['Large JS Bundles',summary.large_js_bundles ?? details.filter((item) => item.size_categories?.includes('LARGE_JS_BUNDLE')).length],
    ['Large CSS / Fonts',summary.large_css_fonts ?? details.filter((item) => item.size_categories?.includes('LARGE_CSS_FONT') || ['STYLESHEET','FONT'].includes(String(item.type || '').toUpperCase()) && item.size_categories?.length).length],
    ['Resource Failures',summary.resource_failures ?? details.filter(resourceIsFailed).length],
  ];
  byId('resource-summary').innerHTML = cards.map(([label,value]) => `<div class="resource-card"><strong>${escapeHtml(value)}</strong><span>${escapeHtml(label)}</span></div>`).join('');
  byId('resource-scope').textContent = `Scope: ${summary.scope || 'scan-wide browser observations'}. ${summary.scan_wide_unique_resources ?? lastReport?.resource_inventory?.length ?? details.length} unique resources; ${summary.scan_wide_calls ?? summary.resources_observed ?? details.length} observed calls across the scan. ${summary.route_scoped_calls ?? summary.route_resource_call_count ?? 'Not recorded'} route-attributed calls (a shared resource may belong to multiple routes).`;
  const transferCard = byId('resource-summary').children[1];
  transferCard.title = `${summary.resources_with_transfer_size ?? measurable.length} of ${summary.resources_observed ?? details.length} resource observations expose transfer bytes; missing sizes are excluded, so this is a measured subtotal.`;
  renderResourceDetails();
}

function renderFailedEndpoints() {
  // Reuse passive, sanitized aggregates. An unfinished transfer may still
  // contain a definitive HTTP failure; policy blocks alone are not failures.
  const positive = value => Number.isFinite(Number(value)) ? Math.max(0, Number(value)) : 0;
  const failureStatuses = item => Object.entries(item.response_status_counts || {})
    .map(([status,count]) => [status, positive(count) - positive(item.challenge_status_counts?.[status])])
    .filter(([status,count]) => Number(status) >= 400 && Number(status) < 600 && count > 0);
  const httpFailures = item => failureStatuses(item).reduce((total,[,count]) => total + count, 0);
  const routes = lastReport?.route_inventory || lastReport?.results || [];
  const routeNames = identities => (identities || []).map(identity => {
    const route = routes.find(item => [item.route_id,item.normalized_route_identity,item.canonical_route,item.url].includes(identity));
    return route?.route_name || route?.route_label || identity;
  }).join(', ') || 'Not recorded';
  const rows = [];
  for (const item of lastReport?.api_inventory || []) {
    const http = item.challenged_calls ? httpFailures(item)
      : Math.max(httpFailures(item), positive(item.status_4xx) + positive(item.status_5xx));
    const network = positive(item.network_failures), body = positive(item.response_body_failures);
    if (!http && !network && !body) continue;
    rows.push({item, kind:'API', method:item.method || 'Not recorded', endpoint:item.endpoint || '',
      routes:item.routes_using_endpoint, affected:positive(item.failure_count ?? item.target_failure_count) || http + network + body,
      categories:[...(http ? ['HTTP_FAILURE'] : []),...(network ? ['NETWORK_FAILURE'] : []),...(body ? ['RESPONSE_BODY_FAILURE'] : [])]});
  }
  for (const item of lastReport?.resource_inventory || []) {
    const http = httpFailures(item), failures = positive(item.failures);
    if (!http && !failures) continue;
    const types = item.failure_type_counts || {};
    const network = positive(types.NETWORK_FAILURE), body = positive(types.RESPONSE_BODY_FAILURE);
    const categories = [...(http ? ['HTTP_FAILURE'] : []),...(network ? ['RESOURCE_NETWORK_FAILURE'] : []),
      ...(body ? ['RESPONSE_BODY_FAILURE'] : [])];
    rows.push({item, kind:`Resource: ${item.type || 'OTHER'}`, method:item.method || 'Not recorded', endpoint:item.path || '',
      routes:item.routes_using_resource, affected:failures || http,
      categories:categories.length ? categories : ['RESOURCE_FAILURE']});
  }
  for (const row of rows) {
    row.statuses = failureStatuses(row.item)
      .map(([status,count]) => `${status} (${count})`).join(', ') || (row.categories.includes('HTTP_FAILURE') ? '4xx / 5xx (exact code not recorded)' : 'No HTTP error recorded');
    Object.assign(row, {route_names:routeNames(row.routes), classification:row.categories.join(', '),
      first_seen:row.item.first_seen || '', last_seen:row.item.last_seen || ''});
  }
  rows.sort((left, right) => compareValues(left[failedSort.key], right[failedSort.key], numericIssueKeys.has(failedSort.key)) * failedSort.direction);
  updateAriaSort('[data-failed-sort]', failedSort, 'failedSort');
  byId('failed-endpoint-count').textContent = `${rows.length} failed endpoint/resource identities; affected calls are counted per row, not unique routes.`;
  byId('failed-endpoint-list').innerHTML = rows.map((row,index) => {
    const statuses = row.statuses;
    return `<tr><td>${escapeHtml(row.kind)}</td><td>${escapeHtml(row.method)}</td><td class="resource-path"><strong>${escapeHtml(row.item.host || '')}</strong><code>${escapeHtml(row.endpoint)}</code></td><td>${escapeHtml(routeNames(row.routes))}</td><td>${escapeHtml(statuses)}</td><td>${escapeHtml(row.categories.join(', '))}</td><td>${escapeHtml(row.affected)}</td><td>${escapeHtml(row.item.first_seen || 'Not recorded')}</td><td>${escapeHtml(row.item.last_seen || 'Not recorded')}</td><td><button type="button" class="secondary" data-failed-endpoint="${index}">Inspect failure</button></td></tr>`;
  }).join('') || '<tr><td colspan="10" class="empty-table">No target HTTP, network, or response-body failures were observed. Policy-blocked and unresolved requests remain in their inventories.</td></tr>';
  byId('failed-endpoint-list').querySelectorAll('[data-failed-endpoint]').forEach(button => button.addEventListener('click', () => {
    const row = rows[Number(button.dataset.failedEndpoint)], item = row.item;
    showEvidence(`${row.method} ${item.host || ''}${row.endpoint}`, {
      kind:row.kind, method:row.method, host:item.host, endpoint:row.endpoint,
      routes:row.routes || [], failure_classification:row.categories, affected_calls:row.affected,
      first_seen:item.first_seen || null, last_seen:item.last_seen || null,
      response_status_counts:item.response_status_counts || {}, failure_classifications:item.failure_classifications || {},
      failure_type_counts:item.failure_type_counts || {}, lifecycle_status_counts:item.lifecycle_status_counts || {},
      validation_reasons:item.validation_reasons || [], validation_status:item.validation_status || null,
      ...(row.kind === 'API' ? {request_occurrences:apiOccurrenceEvidence(item)} : {}),
    });
  }));
  renderRequestIssues();
}

function renderRequestIssues() {
  // Preserve policy failures and incomplete requests as diagnostic evidence,
  // not as fictitious HTTP or target network failures.
  const count = value => Number.isFinite(Number(value)) ? Math.max(0, Math.trunc(Number(value))) : 0;
  const rows = [];
  for (const [kind, inventory, endpointField, routeField] of [
    ['API', lastReport?.api_inventory || [], 'endpoint', 'routes_using_endpoint'],
    ['Resource', lastReport?.resource_inventory || [], 'path', 'routes_using_resource'],
  ]) {
    for (const item of inventory) {
      const states = {
        POLICY_BLOCKED: Math.max(count(item.blocked_calls), count(item.blocked_count), count(item.validator_blocks), count(item.failure_type_counts?.POLICY_BLOCKED)),
        CANCELED: Math.max(count(item.canceled_calls), count(item.failure_type_counts?.CANCELED)),
        INCOMPLETE: Math.max(count(item.incomplete_calls), count(item.failure_type_counts?.INCOMPLETE)),
      };
      for (const [state, affected] of Object.entries(states)) {
        if (affected) rows.push({kind, item, endpoint:item[endpointField] || '', routes:item[routeField] || [], state, affected});
      }
    }
  }
  const routes = lastReport?.route_inventory || lastReport?.results || [];
  const names = ids => ids.map(id => {
    const match = routes.find(route => [route.route_id, route.normalized_route_identity, route.canonical_route, route.url].includes(id));
    return match?.route_name || match?.route_label || id;
  }).join(', ') || 'Not attributed';
  for (const row of rows) Object.assign(row, {method:row.item.method || 'Not recorded', route_names:names(row.routes)});
  rows.sort((left, right) => compareValues(left[issueSort.key], right[issueSort.key], numericIssueKeys.has(issueSort.key)) * issueSort.direction);
  updateAriaSort('[data-issue-sort]', issueSort, 'issueSort');
  byId('request-issue-count').textContent = String(rows.length) + ' issue categories; these are not target HTTP failures.';
  byId('request-issue-list').innerHTML = rows.map((row, index) =>
    '<tr><td>' + escapeHtml(row.kind) + '</td><td>' + escapeHtml(row.item.method || 'Not recorded') + '</td><td class="resource-path"><strong>' + escapeHtml(row.item.host || '') + '</strong><code>' + escapeHtml(row.endpoint) + '</code></td><td>' + escapeHtml(row.state) + '</td><td>' + escapeHtml(row.affected) + '</td><td>' + escapeHtml(names(row.routes)) + '</td><td><button type="button" class="secondary" data-request-issue="' + index + '">Inspect request issue</button></td></tr>'
  ).join('') || '<tr><td colspan="7" class="empty-table">No blocked, canceled or incomplete requests were observed.</td></tr>';
  byId('request-issue-list').querySelectorAll('[data-request-issue]').forEach(button => button.addEventListener('click', () => {
    const row = rows[Number(button.dataset.requestIssue)];
    showEvidence((row.item.method || '') + ' ' + (row.item.host || '') + row.endpoint, {
      kind:row.kind, method:row.item.method || null, host:row.item.host || null, endpoint:row.endpoint,
      issue_type:row.state, affected_calls:row.affected, associated_routes:row.routes,
      block_reasons:row.item.block_reasons || [], lifecycle_status_counts:row.item.lifecycle_status_counts || {},
      ...(row.kind === 'API' ? {request_occurrences:apiOccurrenceEvidence(row.item)} : {}),
    });
  }));
}

function renderSecurityRecommendations() {
  const recommendations = lastReport?.security_recommendations || [];
  byId('security-list').innerHTML = recommendations.map((item) => `<article class="recommendation risk-${escapeHtml(String(item.risk || 'LOW').toLowerCase())}"><div><span>${escapeHtml(item.category === 'HARDENING_RECOMMENDATION' ? 'Hardening' : (item.severity || 'RECOMMENDATION'))}</span><span class="chip chip-risk">${escapeHtml(item.risk || 'LOW')}</span><strong>${escapeHtml(item.title || item.header || item.type)}</strong></div><p>${escapeHtml(item.evidence || `Recommended content security protection is missing from ${item.affected_document_count || 0} document${item.affected_document_count === 1 ? '' : 's'}.`)}</p>${item.explanation ? `<p><b>Why it matters:</b> ${escapeHtml(item.explanation)}</p>` : ''}${item.remediation ? `<p><b>Remediation:</b> ${escapeHtml(item.remediation)}</p>` : ''}<dl><dt>Header</dt><dd><code>${escapeHtml(item.header || '')}</code></dd><dt>Impact</dt><dd>${escapeHtml(item.impact || 'NON_BLOCKING')}</dd><dt>Affected documents</dt><dd>${escapeHtml(item.affected_document_count || 0)}</dd><dt>Confidence</dt><dd>${escapeHtml(item.confidence || 'Not recorded')}</dd></dl>${item.limitation ? `<small>${escapeHtml(item.limitation)}</small>` : ''}${item.affected_documents?.length ? `<details><summary>Affected resources</summary><p>${escapeHtml(item.affected_documents.join(', '))}</p></details>` : ''}</article>`).join('') || '<p class="empty-detail">No document-level security recommendations were observed.</p>';
  byId('security-raw').textContent = JSON.stringify(recommendations, null, 2);
}

function showEvidence(title, evidence) {
  byId('evidence-title').textContent = title;
  byId('evidence-content').innerHTML = `<pre>${escapeHtml(JSON.stringify(evidence, null, 2))}</pre>`;
  byId('evidence-panel').hidden = false;
  scrollAndFocus(byId('evidence-panel'));
}

function scrollAndFocus(element) {
  element.scrollIntoView({behavior:window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block:'start'});
  if (element.hasAttribute('tabindex')) element.focus({preventScroll:true});
}

function activateSummary(action, value, button) {
  if (action === 'start-page') { scrollAndFocus(byId('authentication-failure')); return; }
  clearRouteDrilldown();
  byId('result-search').value = '';
  byId('navigation-filter').value = byId('result-filter').value = 'all';
  button.classList.add('selected');
  activeDrilldown = action;
  apiFailureOnly = action === 'api-failures';
  byId('api-failed-only').checked = apiFailureOnly;
  if (['business-apis','apis','api-failures'].includes(action)) {
    ['api-method-filter','api-status-filter','api-policy-filter','api-route-filter','api-lifecycle-filter','api-response-filter','api-failure-type-filter'].forEach((id) => { byId(id).value = 'all'; });
    byId('api-search').value = '';
    byId('api-role-filter').value = action === 'business-apis' ? 'APPLICATION_API' : 'all';
  }
  renderRows();
  renderApiInventory();
  if (['business-apis','apis','api-failures'].includes(action)) scrollAndFocus(byId('api-inventory'));
  else if (action === 'security') scrollAndFocus(byId('security-recommendations'));
  else if (action === 'resources') scrollAndFocus(byId('resource-inventory'));
  else if (!byId('page-results').hidden && (Number(value) > 0 || ['discovered','validated','not-tested','out-of-scope'].includes(action))) scrollAndFocus(byId('page-results'));
  else if (Number(value) === 0) showEvidence('No matching evidence', {message:`No ${action.replaceAll('-', ' ')} were observed during this scan.`});
}

function terminationMessage(coverage, tested) {
  const validated = Number(tested?.validated ?? coverage.routes_validated ?? 0);
  const discovered = Number(tested?.known_in_scope ?? coverage.routes_discovered ?? validated);
  const notTested = tested ? Math.max(0, discovered - validated) : Number(coverage.routes_not_tested ?? coverage.routes_remaining ?? 0);
  const reasons = {MAX_ROUTES_REACHED:'Maximum route limit reached.',SCAN_TIMEOUT:'Total scan time budget was exhausted.',USER_CANCELLED:'The scan was cancelled.',MAX_DEPTH_REACHED:'Maximum discovery depth was reached.',DISCOVERY_EXHAUSTED:'All eligible discovered routes were processed.',AUTHENTICATION_INCOMPLETE:'Authentication did not reach an authorized application page.',AUTHENTICATION_BLOCKED:'The configured authentication policy blocked the flow before the application shell became ready.',AUTHENTICATION_REQUIRED:'An authorized application session is required.',AUTH_REQUIRED:'Authentication is required before application coverage can be evaluated.',SESSION_EXPIRED:'The authenticated session expired.',MFA_REQUIRED:'Interactive multi-factor authentication is required; provide a refreshed authorized session.',ACCESS_RESTRICTED:'The target restricted browser access; application coverage is limited.',CHALLENGE_REQUIRED:'An access challenge limited application coverage; its cause was not established.',NAVIGATION_BLOCKED:'Navigation was blocked by policy.'};
  return `${reasons[coverage.termination_reason] || coverage.termination_reason || 'Scan finished.'} ${validated} of ${discovered} discovered routes were validated. ${notTested} ${notTested === 1 ? 'route was' : 'routes were'} not tested.`;
}

function renderNavigationCoverage(report) {
  const summary = {...(report.coverage || {}),...(report.summary || {})};
  const coverage = report.navigation_coverage || {};
  const results = report.results || [];
  const routes = report.route_inventory || results;
  const fallback = {
    controls_discovered:summary.navigation_controls_discovered,
    safe_candidates:summary.routes_eligible,
    visited_views:results.length,
    validated_views:summary.application_routes_validated,
    failed_views:summary.failed_pages,
    skipped_unsafe_controls:summary.unsafe_actions_skipped,
    unreachable_views:results.filter((item) => item.page_load_status === 'FAILED_TO_LOAD').length,
    authentication_blocked_views:routes.filter((item) => authOutcomes.has(item.classification) || ['AUTHENTICATION_BLOCKED','AUTHENTICATION_REQUIRED'].includes(item.authentication_status)).length,
    application_not_ready_views:results.filter((item) => item.application_ready === false).length,
    not_tested_views:summary.routes_not_tested,
    unresolved_controls:summary.navigation_controls_unresolved,
    menus_expanded:summary.navigation_menus_expanded,
    successful_views:summary.healthy_routes,
  };
  const metrics = [['controls_discovered','Discovered controls (observations)'],['safe_candidates','Safe route/view candidates'],['menus_expanded','Menus expanded'],['visited_views','Visited views'],['validated_views','Application views validated'],['successful_views','Successful views'],['failed_views','Failed views'],['skipped_unsafe_controls','Unsafe controls skipped'],['unreachable_views','Unreachable views'],['authentication_blocked_views','Authentication-blocked views'],['application_not_ready_views','Application not ready'],['not_tested_views','Not tested views'],['unresolved_controls','Unresolved controls']];
  byId('navigation-coverage-metrics').innerHTML = metrics.map(([key,label]) => `<div class="resource-card"><strong data-navigation-metric="${key}">${escapeHtml(coverage[key] ?? fallback[key] ?? 'Not recorded')}</strong><span>${escapeHtml(label)}</span></div>`).join('');
  const limitations = [...new Set((coverage.limitations || report.coverage?.coverage_reasons || summary.coverage_reasons || []).map((reason) => typeof reason === 'string' ? reason : reason.message || reason.code).filter(Boolean))];
  byId('navigation-coverage-limitations').textContent = `Coverage limitations: ${limitations.join('; ') || 'No limits were reported for the observed reachable scope.'} Total application coverage remains unknown. Safe candidates are unique eligible route identities; discovered controls are observations across visited views.`;
  const root = {groups:new Map(),routes:[]};
  routes.forEach((route,index) => {
    const name = route.route_name || route.route_label || route.display_path || 'Unnamed view';
    const hierarchy = Array.isArray(route.navigation_hierarchy) ? route.navigation_hierarchy.filter((part) => typeof part === 'string' && part.trim()) : [];
    if (hierarchy[hierarchy.length - 1] === name) hierarchy.pop();
    if (!hierarchy.length && route.parent_route_name) hierarchy.push(route.parent_route_name);
    let node = root;
    hierarchy.slice(0, 12).forEach((label) => {
      if (!node.groups.has(label)) node.groups.set(label,{groups:new Map(),routes:[]});
      node = node.groups.get(label);
    });
    node.routes.push({route,index,name});
  });
  function renderNode(node) {
    const groups = [...node.groups].map(([label,children]) => `<li><details><summary>${escapeHtml(label)}</summary><ul>${renderNode(children)}</ul></details></li>`).join('');
    return groups + node.routes.map(({route,index,name}) => {
      const ids = [route.route_id,route.normalized_route_identity,route.canonical_route,route.url].filter(Boolean);
      const apis = (report.api_inventory || []).filter((api) => (api.routes_using_endpoint || []).some((id) => ids.includes(id)));
      return `<li class="navigation-view"><button type="button" class="secondary" data-navigation-route="${index}" aria-expanded="false" aria-controls="route-inspector">${escapeHtml(name)}</button><span class="outcome-badge ${statusClass(route.classification)}">${escapeHtml(route.classification || 'NOT_TESTED')}</span>${apis.length ? `<details><summary>Associated APIs (${apis.length})</summary><ul>${apis.map((api) => `<li><code>${escapeHtml(api.method)} ${escapeHtml(api.host)}${escapeHtml(api.endpoint)}</code> <span>${escapeHtml(api.validation_outcome || api.observation_outcome || 'OBSERVED')}</span></li>`).join('')}</ul></details>` : '<small>No attributed API activity observed.</small>'}</li>`;
    }).join('');
  }
  byId('navigation-tree').innerHTML = renderNode(root) || '<li>No navigation views were observed.</li>';
  byId('navigation-tree').querySelectorAll('[data-navigation-route]').forEach((button) => button.addEventListener('click', () => showRouteInspector(routes[Number(button.dataset.navigationRoute)], button)));
}

function renderCoverageDimensions(report) {
  const dimensions = report.coverage_dimensions || {};
  const labels = {execution:'Execution completeness',navigation:'Navigation coverage',authentication:'Authentication readiness',api:'API observation coverage'};
  byId('coverage-dimensions').innerHTML = Object.entries(labels).map(([key,label]) => {
    const dimension = dimensions[key] || {};
    const status = dimension.status || 'UNKNOWN';
    const reason = dimension.reason || 'This report did not record a separate assessment for this dimension.';
    return `<section class="coverage-dimension" data-coverage-dimension="${key}"><h3>${label}</h3><strong>${escapeHtml(status)}</strong><p>${escapeHtml(reason)}</p></section>`;
  }).join('');
}

function authenticationDiagnosticEvidence(item) {
  const code = value => typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,79}$/.test(value) ? value : null;
  const host = value => typeof value === 'string' && /^[a-z0-9.:-]{1,253}$/i.test(value) ? value : null;
  const flag = value => typeof value === 'boolean' ? value : null;
  return {
    reason:code(item.reason), protocol:code(item.protocol),
    source_host:host(item.source_host), destination_host:host(item.destination_host),
    source_approved:flag(item.source_approved), destination_approved:flag(item.destination_approved),
    flow_active:flag(item.flow_active), affects_authentication:flag(item.affects_authentication),
    policy_reason:code(item.policy_reason), phase:code(item.phase),
  };
}

function authenticationHostApprovalSummary(configuration = {}) {
  configuration = configuration || {};
  const count = key => Number.isSafeInteger(configuration[key]) && configuration[key] >= 0 ? configuration[key] : null;
  const effective = count('authentication_host_count');
  const submitted = count('submitted_authentication_host_count');
  const operator = count('operator_authentication_host_count');
  if (effective === null && submitted === null && operator === null) return null;
  const total = effective === null ? 'Approved authentication host count: not recorded.'
    : `${effective} approved authentication host${effective === 1 ? '' : 's'}.`;
  const sources = submitted === null && operator === null ? 'Approval source counts were not recorded.'
    : `Submitted manually: ${submitted ?? 'Not recorded'}; operator configuration: ${operator ?? 'Not recorded'}. Source counts may overlap.`;
  return `${total} ${sources}`;
}

const ROUTE_STATE_LABELS = {
  VALIDATED:['Validated','good'], RENDERED:['Rendered, not ready','warning'], NAVIGATION_ATTEMPTED:['Attempted','warning'],
  AUTHENTICATION_BLOCKED:['Sign-in blocked','bad'], AUTHORIZATION_DENIED:['Access denied','bad'], POLICY_BLOCKED:['Policy blocked','bad'],
  NAVIGATION_FAILED:['Navigation failed','bad'], TIMEOUT:['Timed out','bad'], INCOMPLETE:['Incomplete','warning'], DISCOVERED:['Not visited','muted'],
  ACTIVATION_TIMEOUT:['Activation timed out','bad'], NO_OBSERVABLE_CHANGE:['No visible change','muted'],
  SKIPPED_OUT_OF_SCOPE:['Out of scope','muted'],
};

function outcomeChip(item) {
  const outcome = item.navigation_outcome;
  if (!outcome) return `<span class="dimension-state">${escapeHtml(item.navigation_type || 'DOCUMENT_NAVIGATION')}</span>`;
  const kind = ['ACTIVATION_TIMEOUT','POLICY_BLOCKED'].includes(outcome) ? 'bad' : ['NO_OBSERVABLE_CHANGE','EXTERNAL_NAVIGATION'].includes(outcome) ? 'muted' : 'info';
  return `<span class="chip chip-${kind} outcome-chip" title="${escapeHtml(outcome)}">${escapeHtml(NAVIGATION_OUTCOME_LABELS[outcome] || outcome)}</span>`;
}

function stateChip(state) {
  const [label, kind] = ROUTE_STATE_LABELS[state] || [state || 'Not recorded', 'muted'];
  return `<span class="chip chip-${kind}" title="${escapeHtml(state || '')}">${escapeHtml(label)}</span>`;
}

function renderRouteStateOverview(report) {
  const summary = report.summary || {}, states = summary.route_states || {};
  const section = byId('route-state-overview');
  section.hidden = !Object.keys(states).length;
  if (section.hidden) { section.replaceChildren(); return; }
  const funnel = [
    ['Discovered', Number(summary.routes_discovered || 0)], ['Visited', Number(summary.routes_visited ?? summary.routes_validated ?? 0)],
    ['Rendered', Number(summary.routes_rendered || 0)], ['Validated', Number(summary.routes_application_validated || 0)],
    ['Healthy', Number(summary.page_outcomes?.PASSED ?? summary.healthy_routes ?? 0)],
  ];
  const top = Math.max(1, ...funnel.map(([, count]) => count));
  const outcomes = Object.entries(states).filter(([state, count]) => count && state !== 'VALIDATED');
  section.innerHTML = `<div class="section-heading"><h3>Route coverage</h3><p>A discovered route counts as validated only after the browser loads it and observes application readiness.</p></div>
    <ol class="funnel">${funnel.map(([label, count]) => `<li><span class="funnel-bar"><span class="funnel-fill" data-fill="${Math.round(count / top * 100)}"></span></span><strong>${count}</strong><span>${label}</span></li>`).join('')}</ol>
    <div class="state-chips">${outcomes.map(([state, count]) => `<button type="button" class="state-filter" data-route-state="${escapeHtml(state)}">${stateChip(state)}<b>${count}</b></button>`).join('') || '<span class="empty-detail">Every visited route was validated.</span>'}</div>`;
  // Inline style attributes are blocked by the strict CSP; size the bars here.
  section.querySelectorAll('.funnel-fill').forEach((bar) => { bar.style.width = `${bar.dataset.fill}%`; });
  section.querySelectorAll('[data-route-state]').forEach((button) => button.addEventListener('click', () => {
    const active = routeStateFilter === button.dataset.routeState;
    clearRouteDrilldown();
    byId('result-filter').value = byId('navigation-filter').value = 'all';
    byId('result-search').value = '';
    routeStateFilter = active ? '' : button.dataset.routeState;
    section.querySelectorAll('[data-route-state]').forEach((other) => other.classList.toggle('active', other.dataset.routeState === routeStateFilter));
    renderRows();
    byId('route-table-wrap').scrollIntoView({behavior:'smooth', block:'start'});
  }));
}

function unverifiedPostEndpoints(report) {
  // Observed POSTs blocked only because nobody approved them as read-only.
  return (report.api_inventory || []).filter((item) => item.method === 'POST' && Number(item.blocked_count || 0) > 0
    && item.traffic_class !== 'AUTHENTICATION' && (item.post_classifications || []).includes('POST_READ_ONLY_UNVERIFIED')
    && typeof item.host === 'string' && typeof item.endpoint === 'string' && item.endpoint.startsWith('/'));
}

function renderPostApprovalReview(report) {
  const section = byId('post-approval-action');
  const endpoints = unverifiedPostEndpoints(report);
  section.hidden = !endpoints.length;
  if (!endpoints.length) { section.replaceChildren(); return; }
  section.innerHTML = `<div><h3>${endpoints.length} POST endpoint${endpoints.length === 1 ? ' was' : 's were'} blocked as unverified</h3>
    <p>Blocked requests never reach the application, so their results cannot be validated. Approve only endpoints you know are read-only (for example search or lookup); every other POST stays blocked and request bodies are never logged or replayed.</p>
    <ul class="post-review-list">${endpoints.map((item, index) => `<li><label><input type="checkbox" data-post-approval="${index}"> <code>POST ${escapeHtml(item.host)}${escapeHtml(item.endpoint)}</code></label>
      <span class="chip chip-count">${escapeHtml(item.blocked_count)} blocked</span><small>${escapeHtml((item.routes_using_endpoint || []).length)} route${(item.routes_using_endpoint || []).length === 1 ? '' : 's'}</small></li>`).join('')}</ul></div>
    <div class="action-buttons"><button type="button" id="approve-selected-posts">Approve selected as read-only</button><button type="button" class="secondary" id="approve-posts-and-rerun">Approve and run again</button></div>`;
  const approve = () => {
    const selected = [...section.querySelectorAll('[data-post-approval]:checked')].map((input) => endpoints[Number(input.dataset.postApproval)]);
    if (!selected.length) { notify('Select at least one read-only POST endpoint to approve.', true); return false; }
    const existing = new Set([...document.querySelectorAll('.read-post-operation')].map((row) =>
      `${row.querySelector('.operation-host').value.trim().toLowerCase()} ${row.querySelector('.operation-path').value.trim()}`));
    const skipped = [];
    for (const item of selected) {
      // Inventory identities replace IDs with {id}; approvals use bounded {segment} patterns.
      const path = item.endpoint.replace(/\{[a-z_]+\}/gi, '{segment}');
      const pattern = path.includes('{segment}');
      if (pattern && path.split('/').filter((part) => part && part !== '{segment}').length < 2) { skipped.push(item.endpoint); continue; }
      if (existing.has(`${item.host.toLowerCase()} ${path}`)) continue;
      addReadPostOperation();
      const row = [...document.querySelectorAll('.read-post-operation')].pop();
      row.querySelector('.operation-host').value = item.host.toLowerCase();
      row.querySelector('.operation-path').value = path;
      row.querySelector('.operation-path-type').value = pattern ? 'path_pattern' : 'path';
      row.querySelector('.operation-description').value = 'Approved from scan review';
    }
    if (skipped.length) notify(`Not approved (needs an exact path you add manually): ${skipped.join(', ')}`, true);
    byId('read-post-settings').open = true;
    notify(`Approved ${selected.length} POST endpoint${selected.length === 1 ? '' : 's'} as read-only. Review them under Approved read-only API operations.`);
    return true;
  };
  byId('approve-selected-posts').addEventListener('click', approve);
  byId('approve-posts-and-rerun').addEventListener('click', () => { if (approve()) form.requestSubmit(); });
}

function renderAuthenticationAction(report) {
  const hosts = report.suggested_authentication_hosts || [];
  const section = byId('authentication-action');
  section.hidden = !hosts.length;
  if (!hosts.length) { section.replaceChildren(); return; }
  const blocked = Number(report.summary?.route_states?.AUTHENTICATION_BLOCKED || 0);
  section.innerHTML = `<div><h3>Sign-in blocked by ${hosts.length === 1 ? 'an unapproved identity host' : 'unapproved identity hosts'}</h3>
    <p>${blocked ? `${blocked} route${blocked === 1 ? '' : 's'} could not sign in. ` : ''}The application signs in through ${hosts.map((host) => `<code>${escapeHtml(host)}</code>`).join(', ')}. Approve only hosts you trust as this portal's identity provider; requests stay read-only and every other destination remains blocked.</p></div>
    <div class="action-buttons"><button type="button" id="approve-suggested-hosts">Add to Authentication hosts</button><button type="button" class="secondary" id="approve-and-rerun">Add and run again</button></div>`;
  const approve = () => {
    const input = byId('authentication-hosts');
    input.value = [...new Set([...splitList(input.value), ...hosts])].join(', ');
    input.dispatchEvent(new Event('input'));
    notify(`Added ${hosts.join(', ')} to Authentication hosts.`);
  };
  byId('approve-suggested-hosts').addEventListener('click', approve);
  byId('approve-and-rerun').addEventListener('click', () => { approve(); form.requestSubmit(); });
}

function renderAuthenticationDiagnostics(report) {
  const diagnostics = (report.authentication_diagnostics || []).map(authenticationDiagnosticEvidence);
  const approvalSummary = authenticationHostApprovalSummary(report.scan_configuration);
  byId('authentication-diagnostics').hidden = diagnostics.length === 0 && approvalSummary === null;
  const reasons = {
    AUTHENTICATION_HOSTS_REQUIRED:'No identity-provider hosts were approved. Submit the exact approved hosts or ask an administrator to configure a separate approval policy; a mounted profile does not approve them.',
    AUTHENTICATION_HOST_NOT_APPROVED:'The authentication destination was not explicitly approved.',
    AUTHENTICATION_FLOW_NOT_ACTIVE:'No authorized authentication transaction was active for this request.',
    AUTHENTICATION_SOURCE_NOT_APPROVED:'The request did not originate from an approved portal or identity-provider context.',
    AUTHENTICATION_PROTOCOL_MISMATCH:'The request did not match the required authentication protocol context.',
    AUTHENTICATION_POLICY_BLOCKED:'A separate security policy blocked the authentication request.',
  };
  const groups = report.authentication_diagnostic_groups || [];
  if (groups.length) {
    byId('authentication-diagnostic-count').textContent = `${diagnostics.length} authentication policy observations grouped into ${groups.length} root cause${groups.length === 1 ? '' : 's'}. ${approvalSummary || 'Authentication host approval counts were not recorded.'} Every individual record remains in the JSON export. Authentication approvals do not expand crawler or general API scope.`;
    byId('authentication-diagnostic-list').innerHTML = groups.map((group, index) => `<li class="diagnostic-group${group.affects_authentication ? ' affects' : ''}">
      <div class="diagnostic-head"><strong>${escapeHtml(group.reason || 'AUTHENTICATION_POLICY_BLOCKED')}</strong><span class="chip chip-count">${escapeHtml(group.occurrences)}×</span>${group.affects_authentication ? '<span class="chip chip-bad">Affects sign-in</span>' : '<span class="chip chip-muted">Impact not established</span>'}</div>
      <p>${escapeHtml(reasons[group.reason] || 'Review the original policy decision and authorized session configuration.')}</p>
      <code>${escapeHtml(group.protocol || 'Not recorded')}: ${escapeHtml(group.source_host || 'unknown source')} → ${escapeHtml(group.destination_host || 'unknown destination')}</code>
      <p>Policy: ${escapeHtml(group.policy_reason || 'Not recorded')}.${group.suggested_authentication_host ? ` Approve <code>${escapeHtml(group.suggested_authentication_host)}</code> under Authentication hosts if it is this portal's identity provider.` : ''}</p>
      ${group.routes?.length ? `<details><summary>${escapeHtml(group.routes.length)} affected route${group.routes.length === 1 ? '' : 's'}</summary><p>${escapeHtml(group.routes.join(', '))}</p></details>` : ''}
      <button type="button" class="secondary" data-authentication-group="${index}">Inspect evidence</button></li>`).join('');
    byId('authentication-diagnostic-list').querySelectorAll('[data-authentication-group]').forEach(button => {
      button.addEventListener('click', () => showEvidence('Authentication policy root cause', groups[Number(button.dataset.authenticationGroup)]));
    });
    return;
  }
  byId('authentication-diagnostic-count').textContent = `${diagnostics.length} authentication policy observations. ${approvalSummary || 'Authentication host approval counts were not recorded.'} Showing ${Math.min(50, diagnostics.length)} records; all records remain in the JSON export. Authentication approvals do not expand crawler or general API scope.`;
  byId('authentication-diagnostic-list').innerHTML = diagnostics.slice(0, 50).map((item, index) =>
    `<li><strong>${escapeHtml(item.reason || 'AUTHENTICATION_POLICY_BLOCKED')}</strong><p>${escapeHtml(reasons[item.reason] || 'Review the original policy decision and authorized session configuration.')}</p><code>${escapeHtml(item.protocol || 'Not recorded')} - ${escapeHtml(item.destination_host || 'Not recorded')}</code><p>Policy: ${escapeHtml(item.policy_reason || 'Not recorded')}. Protected coverage affected: ${item.affects_authentication === true ? 'Yes' : 'Not established'}.</p><button type="button" class="secondary" data-authentication-diagnostic="${index}">Inspect authentication decision</button></li>`
  ).join('');
  byId('authentication-diagnostic-list').querySelectorAll('[data-authentication-diagnostic]').forEach(button => {
    button.addEventListener('click', () => showEvidence('Authentication policy decision', diagnostics[Number(button.dataset.authenticationDiagnostic)]));
  });
}

function failedAuthenticationReport(report) {
  if (report.scan_status !== 'FAILED' || report.authentication_status !== 'FAILED') return report;
  // Defense in depth: a failed global authentication gate can never display
  // application observations, including legacy or incorrectly merged data.
  const summary = {routes_discovered:0,routes_validated:0,routes_tested:0,
    healthy_routes:0,routes_with_warnings:0,failed_pages:0,routes_not_tested:0,
    unique_apis:0,business_apis:0,api_failures:0,resource_failures:0,slow_pages:0,read_only_blocks:0,
    duration_ms:report.summary?.duration_ms,total_scan_duration_ms:report.summary?.total_scan_duration_ms,
    route_coverage:'NOT_STARTED',post_summary:{},post_diagnostics:{}};
  const failureReason = FAILURE_TITLES[report.authentication_error?.category] || 'Authentication failed before application discovery and validation.';
  const startFailure = Object.hasOwn(FAILURE_TITLES, report.authentication_error?.category);
  if (report.start_page && PAGE_OUTCOMES[report.start_page.page_outcome]) {
    summary.page_outcomes = Object.fromEntries(Object.keys(PAGE_OUTCOMES).map((code) => [code, Number(code === report.start_page.page_outcome)]));
  }
  return {...report, summary, pages:0, results:[],route_inventory:[],not_tested_routes:[],sitemap:undefined,
    skipped_routes:[],api_inventory:[],business_api_inventory:[],api_request_occurrences:[],
    resource_inventory:[],resource_details:[],resource_summary:{},network_observation:{},security_recommendations:[],
    coverage_dimensions:{execution:{status:'FAILED',reason:failureReason},authentication:{status:startFailure ? 'NOT_TESTED' : 'FAILED',reason:failureReason},
      navigation:{status:'NOT_STARTED',reason:failureReason},api:{status:'NOT_STARTED',reason:failureReason}},
    navigation_coverage:{controls_discovered:0,safe_candidates:0,visited_views:0,validated_views:0,
      failed_views:0,skipped_unsafe_controls:0,unreachable_views:0,authentication_blocked_views:0,
      application_not_ready_views:0,not_tested_views:0,unresolved_controls:0,menus_expanded:0,successful_views:0,
      limitations:[failureReason]},
    coverage:{coverage_grade:'NOT_STARTED',coverage_status:'NOT_STARTED',coverage_reasons:[failureReason],
      routes_discovered:0,routes_validated:0,routes_tested:0,routes_not_tested:0,routes_remaining:0,
      navigation_controls_discovered:0,navigation_controls_activated:0,navigation_controls_unresolved:0,
      execution_status:'FAILED',termination_reason:report.authentication_error?.category || 'AUTHENTICATION_FAILED'}};
}

// A failed start gate also covers site, transport and configuration problems.
// These categories do not establish that the application rejected a login.
const FAILURE_TITLES = {
  UNRESOLVED_REDIRECT:'The starting page returned an incomplete redirect',
  AUTHENTICATION_REQUIRED:'Sign-in required to validate this page',
  BROWSER_UNAVAILABLE:'Selected browser unavailable — page validation not started',
  CHALLENGE_REQUIRED:'Site challenged the automated browser — validation not started',
  ACCESS_RESTRICTED:'Site denied access — validation not started',
  DNS_ERROR:'Hostname did not resolve — validation not started', NETWORK_ERROR:'Site unreachable — validation not started',
  TLS_ERROR:'TLS verification failed — validation not started', HTTP_ERROR:'Site returned an error — discovery not started',
  PAGE_RENDER_ERROR:'Starting page did not render — discovery not started',
  NAVIGATION_ERROR:'Could not open the starting page — validation not started',
  TIMEOUT:'Starting page timed out — validation not started',
  APPLICATION_NOT_READY:'Application did not become ready — validation not started',
  AUTHENTICATION_CONFIGURATION_ERROR:'Scan configuration error — validation not started',
};

function renderAuthenticationFailure(report) {
  const failed = Boolean(report.start_page && report.authentication_error)
    || report.scan_status === 'FAILED' && report.authentication_status === 'FAILED';
  byId('authentication-failure').hidden = !failed;
  const start = byId('start-page-status');
  start.replaceChildren();
  start.hidden = true;
  if (!failed) { byId('authentication-failure-details').replaceChildren(); return; }
  const error = report.authentication_error || {};
  // Without sign-in, a start-page timeout means the site did not answer in
  // time; no identity provider is involved. The reported category is unchanged.
  const anonymousTimeout = error.category === 'AUTHENTICATION_TIMEOUT'
    && report.scan_configuration?.authentication_mode === 'none';
  const shownCategory = anonymousTimeout ? 'TIMEOUT' : error.category;
  // Name what actually stopped the scan; a public site's bot challenge or an
  // unreachable host is not an authentication failure.
  byId('authentication-failure-title').textContent = FAILURE_TITLES[shownCategory] || 'Authentication failed — application validation not started';
  const code = value => typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,79}$/.test(value) ? value : 'NOT_RECORDED';
  const evidence = {scan_status:code(report.scan_status),authentication_status:code(report.authentication_status),category:code(error.category),
    stage:code(error.stage),route_coverage:'NOT_STARTED',discovered_routes:0,validated_routes:0,tested_routes:0};
  if (Object.hasOwn(FAILURE_TITLES, error.category)) delete evidence.authentication_status;
  const page = report.start_page;
  if (page && PAGE_OUTCOMES[page.page_outcome]) {
    const parts = [PAGE_OUTCOMES[page.page_outcome].label];
    if (Number.isInteger(page.status)) parts.push(`Observed HTTP ${page.status}`);
    try {
      const url = new URL(page.requested_url);
      if (['http:', 'https:'].includes(url.protocol)) parts.push(url.origin + url.pathname);
    } catch (_) { /* No usable starting URL. */ }
    start.textContent = parts.join(' · ');
    start.hidden = false;
  }
  if (Number.isInteger(error.http_status) && error.http_status >= 100 && error.http_status <= 599) evidence.http_status = error.http_status;
  if (typeof error.method === 'string' && /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/.test(error.method)) evidence.method = error.method;
  if (typeof error.endpoint === 'string') {
    try {
      const endpoint = new URL(error.endpoint, window.location.origin);
      if (['https:','http:'].includes(endpoint.protocol)) evidence.endpoint = `${error.endpoint.startsWith('/') ? '' : endpoint.origin}${endpoint.pathname}`;
    } catch (_) { /* Malformed diagnostic URLs are not displayed. */ }
  }
  if (error.policy_decision) evidence.policy_decision = code(error.policy_decision);
  if (Number.isFinite(error.duration_ms) && error.duration_ms >= 0) evidence.duration_ms = error.duration_ms;
  const guidance = {
    UNRESOLVED_REDIRECT:'Check that the redirect has an approved, usable destination.',
    BROWSER_UNAVAILABLE:'Ask the operator to install the selected Playwright engine or select an installed browser.',
    CHALLENGE_REQUIRED:'A browser challenge prevented page checks. Ask the site owner to allow this validator or provide an approved test site.',
    ACCESS_RESTRICTED:error.http_status === 429
      ? 'The site limited requests. Wait for the site’s retry window before scanning again.'
      : 'The site denied access to this browser. Confirm the URL and ask the site owner whether this environment can run automated checks.',
    HTTP_ERROR:'Check the starting URL and the server response before retrying. The validator could not discover links on this page.',
    PAGE_RENDER_ERROR:'The starting page was blank or showed an application error. Check that its scripts, APIs and other required resources load from the validator’s network.',
    NAVIGATION_ERROR:'Check the starting URL and the redirect chain from the validator’s network.',
    TIMEOUT:'Check the site’s response time and the navigation and readiness timeouts.',
    NETWORK_ERROR:'Check that the validator can reach this address from its network.',
    DNS_ERROR:'Check that the hostname resolves from the validator’s network.',
    TLS_ERROR:'Check the site certificate and the validator’s trusted certificate authorities.',
    AUTHENTICATION_BLOCKED:'Review the reported policy decision and exact operator-approved authentication destinations. Do not disable read-only, TLS or network security controls.',
    AUTHENTICATION_FAILED:'Complete an authorized login and verify that the application accepts the resulting session.',
    AUTHENTICATION_REQUIRED:'Provide an authorized session or complete the approved authentication workflow before scanning protected routes.',
    AUTHENTICATION_TIMEOUT:'Check identity-provider availability and the configured authentication timeout.',
    SESSION_EXPIRED:'Refresh the selected session profile through the authorized workflow, then start a new scan.',
    IDENTITY_PROVIDER_UNAVAILABLE:'Check identity-provider connectivity and the reported HTTP or network failure.',
    AUTHENTICATION_CONFIGURATION_ERROR:'Review the selected session profile and operator-approved authentication policy.',
    APPLICATION_NOT_READY:'Check application-shell readiness criteria and its timeout. An HTTP 200 login or bootstrap page does not prove readiness.',
  };
  byId('authentication-failure-guidance').textContent = guidance[shownCategory] || 'Review the sanitized authentication diagnostics and authorized session configuration before starting another scan.';
  byId('authentication-failure-details').innerHTML = `<dl>${Object.entries(evidence).map(([key,value]) =>
    `<dt>${escapeHtml(key.replaceAll('_',' '))}</dt><dd>${escapeHtml(value)}</dd>`).join('')}</dl>`;
}

// Only retain opaque job IDs in this tab. The server verifies ownership,
// identical scan scope and completed reports before returning any summaries.
let comparisonIds = [], comparisonVersion = 0;
const comparisonNotes = {
  ACCESS_RESTRICTION: 'Access was restricted. Compare permissions before drawing a browser conclusion.',
  HEALTH_ENDPOINT_FAILURE: 'The independent health endpoint failed. Review it separately from rendering.',
  INSUFFICIENT_EVIDENCE: 'Two distinct tested browsers and complete evidence are required.',
  MULTI_VIEW_SUMMARY: 'Several views were in scope. Compare per-view evidence before attributing a difference.',
  RESPONSE_VARIATION: 'The server responses differed. Review routing, session state and timing.',
  SHARED_FAILURE: 'Browsers observed the same failing check or HTTP error. Review application evidence.',
  FAILURES_REQUIRE_REVIEW: 'One or more checks failed. The cause cannot be attributed to a browser.',
  POSSIBLE_COMPATIBILITY: 'A DOM assertion differed across browsers. Repeat with stable content to check compatibility.',
  NO_FAILURE_OBSERVED: 'No failure observed for the tested page. Review warnings and coverage.'
};
function showComparisonControls(report) {
  const add = byId('comparison-add');
  byId('browser-comparison').hidden = !report.checks?.browser?.identity || !report.scan_id;
  add.disabled = comparisonIds.includes(report.scan_id) || comparisonIds.length >= 8;
  byId('comparison-clear').hidden = !comparisonIds.length;
  if (comparisonIds.length && !add.disabled) {
    byId('comparison-message').textContent = comparisonIds.length + ' earlier runs selected. Add this run to compare.';
  }
}
byId('comparison-clear').addEventListener('click', () => {
  comparisonVersion++;
  comparisonIds = [];
  byId('comparison-data').replaceChildren();
  byId('comparison-message').textContent = '';
  if (lastReport) showComparisonControls(lastReport);
});
byId('comparison-add').addEventListener('click', async () => {
  if (!lastReport?.scan_id || comparisonIds.includes(lastReport.scan_id) || comparisonIds.length >= 8) return;
  const selection = [...comparisonIds, lastReport.scan_id];
  const version = ++comparisonVersion;
  const message = byId('comparison-message');
  byId('comparison-add').disabled = true;
  if (selection.length === 1) {
    comparisonIds = selection;
    byId('comparison-clear').hidden = false;
    message.textContent = 'One run selected. Choose another browser, keep the same settings and start a new scan.';
    return;
  }
  try {
    const data = await requestJson('/api/browser-comparisons', {method:'POST',
      headers:{'content-type':'application/json'}, body:JSON.stringify({scan_ids:selection})}, 'Comparison');
    if (version !== comparisonVersion) return;
    const table = document.createElement('table');
    const head = table.createTHead().insertRow();
    for (const name of ['Browser', 'Engine', 'Outcome', 'HTTP', 'Validated', 'Blocked', 'Failed assertions', 'First view']) {
      const th = document.createElement('th');
      th.scope = 'col';
      th.textContent = name;
      head.append(th);
    }
    const body = table.createTBody();
    for (const run of data.runs) {
      const row = body.insertRow();
      const label = [run.browser || run.requested, run.version, run.fallback ? 'from ' + run.requested : ''].filter(Boolean).join(' ');
      for (const value of [label, run.engine, run.result, run.http, run.known ? run.validated + '/' + run.known : null,
        run.blocked, run.failed_assertions.join(', ') || '—', run.first_view_ms == null ? null : run.first_view_ms + ' ms']) {
        const cell = row.insertCell();
        cell.dataset.label = head.cells[cell.cellIndex].textContent;
        cell.textContent = value ?? '—';
      }
    }
    comparisonIds = selection;
    byId('comparison-data').replaceChildren(table);
    message.textContent = selection.length + ' runs · ' + data.distinct_tested_browsers + ' distinct tested browsers · ' +
      comparisonNotes[data.finding];
  } catch (error) {
    if (version !== comparisonVersion) return;
    byId('comparison-add').disabled = false;
    message.textContent = error.message;
  }
});
window.addEventListener('pagehide', () => byId('comparison-clear').click());

function renderHealthChecks(report) {
  const assertions = byId('assertion-results');
  assertions.hidden = !report.assertion_results?.length;
  assertions.replaceChildren();
  if (!assertions.hidden) {
    const counts = report.assertion_summary;
    const heading = document.createElement('h3');
    heading.textContent = 'Endpoint assertions · ' + counts.PASS + ' passed · ' + counts.FAIL + ' failed · ' + counts.NOT_TESTED + ' untested';
    const list = document.createElement('ul');
    list.className = 'endpoint-results';
    for (const item of report.assertion_results) {
      const row = document.createElement('li');
      row.textContent = [item.id, item.kind, item.method, item.endpoint, item.outcome, item.reason, item.status,
        item.response_ms == null ? '' : item.response_ms + ' ms'].filter(Boolean).join(' · ');
      list.append(row);
    }
    assertions.append(heading, list);
  }
  const root = byId('health-checks'), metrics = report.health_metrics, checks = report.checks;
  root.replaceChildren();
  root.hidden = !metrics || !checks;
  if (root.hidden) return;
  const coverage = metrics.validation_coverage;
  const labels = [
    ['Connectivity', metrics.connectivity.status, metrics.connectivity.passed + ' of ' + metrics.connectivity.applicable + ' checks passed'],
    ['Application health', metrics.application_health.status, 'Tested evidence only'],
    ['Content access', metrics.content_accessibility.status, metrics.content_accessibility.blocked + ' blocked · ' + metrics.content_accessibility.unverified + ' unverified'],
    ['Validation coverage', coverage.percent == null ? 'Unknown' : coverage.percent + '%', coverage.validated + ' of ' + coverage.known_in_scope + ' known pages and views']
  ];
  const names = {dns:'DNS', tcp:'TCP', tls:'TLS', http:'Anonymous HTTP', browser:'Browser', health_endpoint:'Health endpoint', service_status:'Official service status'};
  const rows = Object.entries(names).map(([key, name]) => {
    const check = checks[key] || {};
    const history = check.history?.map(item => item.status).join(' → ');
    const identity = check.identity;
    const detail = [identity?.actual || check.engine, identity?.rendering_engine, identity?.version,
      identity?.fallback ? 'fallback from ' + identity.requested : '',
      history || check.status, check.classification, check.redirect_stop, check.version,
      check.reason, check.source, check.indicator === 'none' ? 'No incident reported' : check.indicator,
      check.attempts ? check.elapsed_ms + ' ms' : ''].filter(Boolean).join(' · ');
    return '<li><b>' + name + '</b><span>' + escapeHtml(check.outcome || 'NOT_TESTED') + '</span><small>' + escapeHtml(detail.replaceAll('_',' ')) + '</small></li>';
  }).join('');
  root.innerHTML = '<div class="health-metrics">' + labels.map(([name, value, note]) =>
    '<div><span>' + name + '</span><strong>' + escapeHtml(value) + '</strong><small>' + escapeHtml(note) + '</small></div>'
  ).join('') + '</div><details ' + (report.start_page ? 'open' : '') + '><summary>Check evidence</summary><ul>' + rows +
    '</ul><p>HTTP passes when the server replies. Only browser validation counts toward page coverage. Total site coverage remains unknown.</p></details>';
  if (report.accessibility_summary) {
    const counts = report.accessibility_summary;
    const note = document.createElement('p');
    note.textContent = counts.views ? 'Accessibility review · ' + counts.findings + ' potential issues in ' +
      counts.views + ' views · ' + counts.truncated_views + ' sampled at the element limit. See the per-view counts in the report.' :
      'Accessibility review · no measured views';
    root.append(note);
  }
}

// No journey file is sent to the server. Show only bounded fixed labels and
// measured numbers from a local report, never arbitrary strings or HTML.
(() => {
  const picker = byId('journey-browser'), file = byId('journey-file');
  const summary = byId('journey-summary'), clear = byId('journey-clear');
  const browsers = ['auto', 'chrome', 'edge', 'msedge', 'brave', 'opera', 'vivaldi', 'chromium', 'firefox', 'webkit'];
  const actions = ['open', 'goto', 'login', 'click', 'fill', 'scroll', 'wait_for', 'links'];
  let version = 0;
  const command = () => {
    byId('journey-command').textContent = 'python -m app.journeys journey.json --browser ' + picker.value +
      (byId('journey-headless').checked ? ' --headless' : '') + ' --output result.json';
  };
  command();
  picker.addEventListener('change', command);
  byId('journey-headless').addEventListener('change', command);
  function reset() {
    version++;
    file.value = '';
    clear.hidden = true;
    summary.replaceChildren();
  }
  clear.addEventListener('click', reset);
  window.addEventListener('pagehide', reset);
  file.addEventListener('change', async () => {
    const input = file.files[0];
    reset();
    if (!input) return;
    const current = version;
    clear.hidden = false;
    try {
      if (input.size > 1048576) throw new Error();
      const report = JSON.parse(await input.text());
      if (current !== version) return;
      if (report.mode !== 'REAL_USER_BROWSER' || typeof report.headed !== 'boolean' || !browsers.includes(report.browser)
        || !Array.isArray(report.steps) || !report.steps.length || report.steps.length > 51
        || !Array.isArray(report.assertions) || report.assertions.length > 50
        || !['PASS', 'WARNING', 'FAIL', 'INCONCLUSIVE', 'RESTRICTED'].includes(report.outcome)) throw new Error();
      const list = document.createElement('ol');
      for (const step of report.steps) {
        if (!actions.includes(step.action) || !['PASS', 'FAIL', 'RESTRICTED', 'NOT_TESTED'].includes(step.outcome)
          || (step.outcome === 'PASS' && (step.rendered !== true || !Number.isInteger(step.status)
             || step.status < 200 || step.status >= 300 || step.classification !== 'SUCCESS'))) throw new Error();
        const item = document.createElement('li');
        item.textContent = [step.action, step.outcome, Number.isInteger(step.status) ? 'HTTP ' + step.status : '',
          Number.isInteger(step.elapsed_ms) ? step.elapsed_ms + ' ms' : ''].filter(Boolean).join(' · ');
        list.append(item);
      }
      const passes = report.assertions.filter(r => r.outcome === 'PASS').length;
      if (report.outcome === 'PASS' && (passes !== report.assertions.length || report.steps.some(
        s => s.outcome !== 'PASS' && s.reason !== 'AWAITING_USER_LOGIN'))) throw new Error();
      summary.textContent = 'Local report · ' + report.browser + ' · ' + report.outcome + ' · ' +
        passes + ' of ' + report.assertions.length + ' assertions passed';
      summary.append(list);
    } catch {
      if (current === version) summary.textContent = 'Choose a valid local journey report up to 1 MiB.';
    }
  });
})();

function renderReport(report, context = null) {
  if (context && (!isCurrentScan(context.generation, context.scanId)
      || (report.scan_id || report.run_id) !== context.scanId)) return false;
  report = failedAuthenticationReport(report);
  renderHealthChecks(report);
  lastReport = report;
  showComparisonControls(report);
  results.dataset.scanId = report.scan_id || report.run_id || '';
  Object.values(tablePagination).forEach((state) => { state.page = 0; state.key = ''; });
  try { byId('result-title').textContent = new URL(report.target).hostname; }
  catch (_) { byId('result-title').textContent = 'Portal health'; }
  const scanDuration = report.summary.total_scan_duration_ms ?? report.scan_timing?.total_scan_ms ?? report.summary.duration_ms;
  const duration = scanDuration > 1000 ? `${(scanDuration / 1000).toFixed(1)}s` : `${scanDuration}ms`;
  const tested = report.health_metrics?.validation_coverage;
  const validated = tested?.validated ?? report.summary.routes_validated ?? 0;
  const notTested = tested ? tested.unverified : report.summary.routes_not_tested ?? report.summary.not_tested ?? 0;
  const authIssues = Array.isArray(report.results) ? report.results.filter((item) => authOutcomes.has(item.classification)).length : report.summary.auth_issues || 0;
  const accessIssues = report.summary.access_issues ?? (report.results || []).filter((item) => accessOutcomes.has(item.classification)).length;
  const summaryMetrics = [
    ['Discovered routes', report.summary.routes_discovered, '', 'discovered'], ['Validated routes', validated, '', 'validated'], ['Healthy', report.summary.healthy_routes, 'good', 'healthy'], ['Passed with warnings', report.summary.routes_with_warnings, report.summary.routes_with_warnings ? 'warn' : '', 'warnings'], ['Failed', report.summary.failed_pages, report.summary.failed_pages ? 'bad' : 'good', 'failed'], ['Auth issues', authIssues, authIssues ? 'auth' : '', 'auth'], ['Access / challenges', accessIssues, accessIssues ? 'warn' : '', 'access'], ['Not tested', notTested, notTested ? 'warn' : 'good', 'not-tested'], ['Unique APIs observed', report.summary.unique_apis || 0, '', 'apis'], ['API failures', report.summary.api_failures, report.summary.api_failures ? 'bad' : 'good', 'api-failures'], ['Resources observed', report.summary.unique_resources || 0, '', 'resources'], ['Resource failures', report.summary.resource_failures, report.summary.resource_failures ? 'warn' : 'good', 'resource-failures'], ['Console issues', report.summary.console_failures || 0, report.summary.console_failures ? 'warn' : 'good', 'console'], ['Slow routes', report.summary.slow_pages, report.summary.slow_pages ? 'warn' : 'good', 'slow'], ['Read-only blocks', report.summary.read_only_blocks, report.summary.read_only_blocks ? 'warn' : 'good', 'read-only'], ['Security recommendations', report.summary.security_recommendations || 0, report.summary.security_recommendations ? 'warn' : 'good', 'security'], ['Scan duration', duration, '', 'validated'],
  ];
  summaryMetrics.splice(8, 0, ['Business APIs', report.summary.business_apis ?? (report.business_api_inventory || []).length, '', 'business-apis']);
  if (report.summary.external_destinations_discovered) summaryMetrics.splice(8, 0, ['Out of scope', report.summary.external_destinations_discovered, '', 'out-of-scope']);
  if (report.session && (report.session.automatic_renewals || report.session.periodic_refreshes || report.session.recoveries)) {
    const renewals = Number(report.session.automatic_renewals || 0) + Number(report.session.periodic_refreshes || 0);
    summaryMetrics.splice(8, 0, ['Session renewals', renewals, renewals ? 'good' : '', 'validated']);
  }
  const interruption = report.session_interruption, recoveries = Number(report.session?.recoveries || 0);
  if (interruption && report.summary.termination_reason === 'SESSION_EXPIRED') {
    notify(`The session expired after ${validated} validated routes and could not be recovered. Validated routes are kept; the remaining routes were not tested. Refresh the SSO session profile and approve the identity provider host, then scan again.`, true);
  } else if ((report.mid_scan_authentication_blocks || []).length) {
    const hosts = [...new Set(report.mid_scan_authentication_blocks.map((item) => item.destination_host).filter(Boolean))];
    notify(`Session renewal requests were blocked during the scan${hosts.length ? ` (identity host: ${hosts.join(', ')})` : ''}. Add the identity provider host to Authentication hosts so the application can renew its session.`, true);
  } else if (recoveries) {
    notify(`The session expired during the scan and was recovered ${recoveries} time${recoveries === 1 ? '' : 's'}; affected routes were validated again.`);
  }
  // Older totals include warnings among the passes. Modern reports use
  // mutually exclusive page filters above the table.
  let visibleMetrics = report.summary.page_outcomes
    ? summaryMetrics.filter(([, , , action]) => !['healthy','warnings','failed','out-of-scope'].includes(action))
    : summaryMetrics;
  if (report.start_page || report.scan_status === 'FAILED' && report.authentication_status === 'FAILED') {
    // No application checks ran. Zero API/route errors would be misleading.
    visibleMetrics = [['Scan status',report.scan_status,report.scan_status === 'PARTIAL' ? 'warn' : 'bad','start-page']];
    if (!Object.hasOwn(FAILURE_TITLES, report.authentication_error?.category)) {
      visibleMetrics.push(['Authentication status','FAILED','bad','start-page']);
    }
    visibleMetrics.push(['Tested routes',tested?.validated ?? 0,'','start-page'],['Scan duration',duration,'','start-page']);
  }
  byId('summary').innerHTML = visibleMetrics.map(([label, value, kind, action]) => `<button type="button" class="metric ${kind}" data-summary-action="${action}" aria-label="Show ${escapeHtml(label)} evidence"><strong>${escapeHtml(value)}</strong><span>${escapeHtml(label)}</span></button>`).join('');
  byId('summary').querySelectorAll('[data-summary-action]').forEach((button) => button.addEventListener('click', () => activateSummary(button.dataset.summaryAction, button.querySelector('strong').textContent, button)));
  byId('summary').querySelector('[data-summary-action="access"]')?.setAttribute('title','Access restrictions and challenges limit application coverage. They do not establish that credentials are required or that the application failed.');
  const coverage = report.coverage || {};
  const coverageStatus = coverage.coverage_grade || coverage.coverage_status || coverage.scan_completeness || 'UNKNOWN';
  byId('coverage').dataset.limited = String(!['COMPLETE','FULL','COMPLETED'].includes(coverageStatus));
  const executionStatus = coverage.execution_status || 'FINISHED';
  const accessExplanation = accessIssues ? ` Access restrictions/challenges limited application coverage for ${accessIssues} route${accessIssues === 1 ? '' : 's'}. These responses do not establish an authentication requirement or application failure.` : '';
  const limitations = [...new Set([...(coverage.coverage_reasons || []),...(report.summary.coverage_reasons || [])].map((reason) => typeof reason === 'string' ? reason : reason.message || reason.code).filter(Boolean))];
  const metrics = report.summary.discovery_metrics;
  const navigationCounts = metrics ? ` Discovery: ${metrics.raw_discoveries} observations, ${metrics.unique_navigation_targets} unique targets (${metrics.duplicate_discoveries} duplicates merged); ${metrics.attempted_activations} attempted, ${metrics.successful_activations} succeeded, ${metrics.failed_activations} failed, ${metrics.no_observable_change} without visible change, ${metrics.skipped_activations} skipped.`
    : coverage.navigation_controls_discovered != null ? ` Navigation controls: ${coverage.navigation_controls_discovered} discovered, ${coverage.navigation_controls_activated || 0} activated, ${coverage.navigation_controls_unresolved || 0} unresolved.` : '';
  const scopeExplanation = ' The scan covers reachable pages within the configured limits. Across the site, total application coverage remains unknown.';
  byId('coverage').innerHTML = coverageStatus === 'NOT_STARTED' && report.start_page
    ? (tested?.validated ? '<strong>Discovery: NOT_STARTED</strong><span>The starting document was checked. Application discovery could not begin.</span>' : '<strong>Coverage: NOT_STARTED</strong><span>No application pages or browser APIs were validated. Independent checks are reported separately when available.</span>')
    : `<strong>Coverage: ${escapeHtml(coverageStatus)}</strong><span>Execution: ${escapeHtml(executionStatus)}. ${escapeHtml(terminationMessage(coverage, tested))}${escapeHtml(accessExplanation)}${escapeHtml(navigationCounts)}${escapeHtml(scopeExplanation)}</span>${limitations.length ? `<span class="coverage-reasons">Limitations: ${escapeHtml(limitations.join('; '))}</span>` : ''}`;
  if (report.sitemap?.status && report.sitemap.status !== 'DISABLED') {
    const sitemap = document.createElement('span');
    sitemap.id = 'sitemap-status';
    const urls = report.sitemap.urls_discovered ?? 0;
    sitemap.textContent = `Sitemap ${report.sitemap.status.toLowerCase().replaceAll('_',' ')} · ${urls} URL${urls === 1 ? '' : 's'} discovered`;
    byId('coverage').append(sitemap);
  }
  byId('scan-diagnostics-content').innerHTML = `${detailSection('Effective scan configuration', report.scan_configuration || report.scan_config || {})}${detailSection('Scan timing breakdown', report.scan_timing || report.scan_timings || {})}${detailSection('Sitemap discovery', report.sitemap)}`;
  byId('raw-report').textContent = JSON.stringify(report, null, 2);
  activeDrilldown = 'all';
  routeStateFilter = '';
  apiFailureOnly = false;
  byId('api-failed-only').checked = false;
  // A filter left over from a previous scan must not silently hide new POST
  // observations. Column/density preferences remain separate and persistent.
  ['result-filter','navigation-filter','api-method-filter','api-status-filter','api-policy-filter','api-route-filter','api-role-filter','api-lifecycle-filter','api-response-filter','api-failure-type-filter','resource-type-filter','resource-route-filter','resource-status-filter'].forEach((id) => { if (byId(id)) byId(id).value = 'all'; });
  ['result-search','api-search','resource-search'].forEach((id) => { byId(id).value = ''; });
  ['resource-failed-only','resource-large-only'].forEach((id) => { byId(id).checked = false; });
  updateApiMethodFilter(report.api_inventory || []);
  updateApiRouteFilter(report.api_inventory || []);
  renderPageOutcomes(report);
  renderRows();
  renderApiInventory();
  renderResourceSummary();
  renderFailedEndpoints();
  renderSecurityRecommendations();
  renderNavigationCoverage(report);
  renderCoverageDimensions(report);
  renderRouteStateOverview(report);
  renderAuthenticationAction(report);
  renderPostApprovalReview(report);
  renderAuthenticationDiagnostics(report);
  renderAuthenticationFailure(report);
  results.hidden = false;
  panelSizes['route-results'].apply();
  scrollAndFocus(results);
  return true;
}

function startProgress(generation = scanGeneration) {
  const started = Date.now();
  progress.hidden = false;
  byId('cancel-button').disabled = false;
  byId('progress-state').textContent = 'QUEUED';
  byId('progress-route').textContent = '';
  progressTimer = window.setInterval(() => { if (isCurrentScan(generation)) byId('progress-time').textContent = `${Math.round((Date.now() - started) / 1000)}s elapsed`; }, 1000);
}

function updateProgress(status) {
  byId('progress-state').textContent = `${status.state} · ${status.validated} validated · ${status.discovered} discovered · ${status.healthy} healthy · ${status.warnings ?? 0} warnings · ${status.failed} failed`;
  byId('progress-route').textContent = status.current_route ? `Current: ${status.current_route}` : '';
}

function stopProgress(generation = scanGeneration) {
  if (!isCurrentScan(generation)) return;
  if (progressTimer) window.clearInterval(progressTimer);
  progressTimer = null;
  progress.hidden = true;
  activeScanId = null;
}

async function pollScan(scanId, generation = scanGeneration) {
  let transientFailures = 0;
  while (true) {
    assertCurrentScan(generation, scanId);
    let status;
    try {
      status = await requestJson(`/api/scans/${encodeURIComponent(scanId)}`, {}, 'Scan status request');
      assertCurrentScan(generation, scanId);
      if (status.scan_id && status.scan_id !== scanId) throw new Error('Scan status identity mismatch. Start a new scan.');
      transientFailures = 0;
    } catch (error) {
      assertCurrentScan(generation, scanId);
      transientFailures += 1;
      if (transientFailures >= 3) throw error;
      byId('progress-state').textContent = `Connection interrupted · retrying ${transientFailures}/3`;
      await new Promise((resolve) => window.setTimeout(resolve, 1500));
      continue;
    }
    updateProgress(status);
    if (terminalStates.has(status.state)) {
      if (status.state === 'FAILED' && !status.report_ready) throw new Error(status.error || 'Scan failed before producing a report.');
      const report = await requestJson(`/api/scans/${encodeURIComponent(scanId)}/report`, {}, 'Scan report request');
      assertCurrentScan(generation, scanId);
      if ((report.scan_id || report.run_id) !== scanId) throw new Error('Scan report identity mismatch. Results were not displayed.');
      return report;
    }
    await new Promise((resolve) => window.setTimeout(resolve, 1000));
  }
}

function setupScrollSync() {
  scrollSynchronizers.forEach((item) => item.observer?.disconnect());
  scrollSynchronizers = [];
  document.querySelectorAll('[data-scroll-for]').forEach((top) => {
    top.tabIndex = 0;
    const wrap = byId(top.dataset.scrollFor);
    const table = wrap?.querySelector('table');
    if (!wrap || !table) return;
    let syncing = false;
    const update = () => {
      const overflow = wrap.scrollWidth > wrap.clientWidth + 1;
      top.hidden = !overflow;
      top.firstElementChild.style.width = `${wrap.scrollWidth}px`;
      if (overflow) top.scrollLeft = wrap.scrollLeft;
    };
    top.addEventListener('scroll', () => { if (!syncing) { syncing = true; wrap.scrollLeft = top.scrollLeft; syncing = false; } });
    wrap.addEventListener('scroll', () => { if (!syncing) { syncing = true; top.scrollLeft = wrap.scrollLeft; syncing = false; } });
    const observer = window.ResizeObserver ? new ResizeObserver(update) : null;
    observer?.observe(wrap); observer?.observe(table);
    scrollSynchronizers.push({top, wrap, table, observer, update});
    update();
  });
}

function refreshScrollSync() {
  window.requestAnimationFrame(() => scrollSynchronizers.forEach((item) => item.update()));
}

if (!byId('result-filter').querySelector('option[value="access"]')) {
  const option = document.createElement('option');
  option.value = 'access';
  option.textContent = 'Access / challenges';
  byId('result-filter').append(option);
}

if (!byId('api-route-filter')) {
  const label = document.createElement('label');
  label.className = 'field';
  label.innerHTML = '<span>Observed on route</span><select id="api-route-filter"><option value="all">All routes</option></select>';
  document.querySelector('.api-tools')?.append(label);
}

const apiPolicyHeader = document.createElement('th');
apiPolicyHeader.setAttribute('aria-sort', 'none');
apiPolicyHeader.innerHTML = '<button type="button" data-api-sort="policies">Policy</button>';
const apiRoleHeader = document.createElement('th');
apiRoleHeader.setAttribute('aria-sort', 'none');
apiRoleHeader.innerHTML = '<button type="button" data-api-sort="traffic_role">Traffic role</button>';
document.querySelector('#api-table-wrap thead tr').append(apiRoleHeader);
document.querySelector('#api-table-wrap thead tr').append(apiPolicyHeader);
for (const [key,label] of tableColumns.api.slice(21)) {
  const header = document.createElement('th');
  header.setAttribute('aria-sort', 'none');
  header.innerHTML = `<button type="button" data-api-sort="${key}">${label}</button>`;
  document.querySelector('#api-table-wrap thead tr').append(header);
}
const apiRoleLabel = document.createElement('label');
apiRoleLabel.className = 'field';
apiRoleLabel.innerHTML = '<span>Traffic role</span><select id="api-role-filter"><option value="all">All traffic</option></select>';
document.querySelector('.api-tools').append(apiRoleLabel);
const lifecycleSummary = document.createElement('dl');
lifecycleSummary.className = 'api-post-summary';
lifecycleSummary.setAttribute('aria-label', 'Request lifecycle counts across the complete scan');
lifecycleSummary.innerHTML = apiLifecycleSummaryFields.map(([key,label]) => `<div><dt>${label}</dt><dd id="api-lifecycle-${key}">Not recorded</dd></div>`).join('');
document.querySelector('.api-tools').before(lifecycleSummary);
const resourceScope = document.createElement('p');
resourceScope.id = 'resource-scope';
resourceScope.className = 'inventory-scope';
byId('resource-summary').before(resourceScope);
for (const [id,label,option] of [['api-lifecycle-filter','Request lifecycle','All lifecycle states'],['api-response-filter','HTTP response','All HTTP responses'],['api-failure-type-filter','Failure type','All failure types']]) {
  const field = document.createElement('label');
  field.className = 'field';
  field.innerHTML = `<span>${label}</span><select id="${id}"><option value="all">${option}</option></select>`;
  document.querySelector('.api-tools').append(field);
}
byId('api-failure-type-filter').insertAdjacentHTML('beforeend', ['HTTP_4XX','HTTP_5XX','NETWORK_FAILURE','RESPONSE_BODY_FAILURE','POLICY_BLOCKED','CANCELED','INCOMPLETE'].map((value) => `<option value="${value}">${value.replaceAll('_', ' ')}</option>`).join(''));
document.querySelector('#scan-timing-settings .field-grid').insertAdjacentHTML('beforeend', '<label class="field"><span>Per-route total timeout (ms)</span><input id="per-route-timeout" type="number" min="1000" placeholder="Inherit maximum time / route"><small>Bounds the entire route lifecycle, including authentication, navigation and stabilization.</small></label>');
for (const [key,label] of tableColumns.route.slice(13)) {
  const header = document.createElement('th');
  header.setAttribute('aria-sort', 'none');
  header.innerHTML = `<button type="button" data-sort="${key}">${label}</button>`;
  document.querySelector('#route-table-wrap thead tr').append(header);
}
byId('result-filter').insertAdjacentHTML('beforeend', '<option value="not-tested">Not tested</option><option value="SKIPPED">Skipped</option>');
const requestIssueSection = document.createElement('section');
requestIssueSection.id = 'request-issues';
requestIssueSection.className = 'inventory';
requestIssueSection.innerHTML = '<h3>Blocked / Incomplete Requests</h3><p>Policy-blocked, canceled and incomplete requests are shown separately from target HTTP failures. These are passive observations only.</p><p id="request-issue-count" class="inventory-scope"></p><div class="route-table-wrap"><table class="route-table"><thead><tr><th aria-sort="none"><button type="button" data-issue-sort="kind">Kind</button></th><th aria-sort="none"><button type="button" data-issue-sort="method">Method</button></th><th aria-sort="none"><button type="button" data-issue-sort="endpoint">Sanitized endpoint</button></th><th aria-sort="none"><button type="button" data-issue-sort="state">Issue</button></th><th aria-sort="none"><button type="button" data-issue-sort="affected">Calls</button></th><th aria-sort="none"><button type="button" data-issue-sort="route_names">Associated routes/views</button></th><th>Diagnostics</th></tr></thead><tbody id="request-issue-list"></tbody></table></div>';
byId('failed-endpoints').after(requestIssueSection);
const postSummary = document.createElement('dl');
postSummary.className = 'api-post-summary';
postSummary.setAttribute('aria-label', 'Observed POST request counts across the complete scan');
postSummary.innerHTML = [['observed_calls','Observed POST'],['approved_read_only_calls','Approved read-only POST'],['executed_approved_calls','Executed approved POST']].map(([key,label]) => `<div><dt>${label}</dt><dd id="post-summary-${key}">Not recorded</dd></div>`).join('');
document.querySelector('.api-tools').before(postSummary);
const postDiagnostics = document.createElement('dl');
postDiagnostics.className = 'api-post-summary';
postDiagnostics.setAttribute('aria-label', 'HTTP and POST observation diagnostics across the complete scan');
postDiagnostics.innerHTML = postDiagnosticFields.map(([key,label]) => `<div><dt>${label}</dt><dd id="post-diagnostic-${key}">Not recorded</dd></div>`).join('');
postSummary.after(postDiagnostics);
byId('api-policy-filter').insertAdjacentHTML('beforeend', '<option value="approved-post">Approved read-only POST</option><option value="target-failures">Target failures</option>');
setupTableControls('route');
setupTableControls('api');
setupTableControls('resource');
initializeResizablePanel('route-results', 280);
initializeResizablePanel('route-inspector', 260);
byId('route-results-fullscreen').addEventListener('click', toggleRouteResultsFullscreen);
byId('route-results-close').addEventListener('click', closeRouteResultsFullscreen);
byId('route-results-dialog').addEventListener('cancel', (event) => { event.preventDefault(); closeRouteResultsFullscreen(); });
byId('add-read-post').addEventListener('click', addReadPostOperation);
byId('resource-type-filter').addEventListener('change', renderResourceDetails);
byId('resource-large-only').addEventListener('change', renderResourceDetails);
['resource-search','resource-route-filter','resource-status-filter','resource-failed-only'].forEach((id) => byId(id).addEventListener(id === 'resource-search' ? 'input' : 'change', renderResourceDetails));

authMode.addEventListener('change', renderAuthFields);
byId('result-search').addEventListener('input', renderRows);
byId('result-filter').addEventListener('change', () => { clearRouteDrilldown(); renderRows(); });
byId('links').addEventListener('change', () => { byId('page-discovery').disabled = !byId('links').checked; });
byId('navigation-filter').addEventListener('change', renderRows);
['api-search','api-method-filter','api-status-filter','api-policy-filter','api-route-filter','api-role-filter','api-lifecycle-filter','api-response-filter','api-failure-type-filter','api-failed-only'].forEach((id) => byId(id)?.addEventListener(id === 'api-search' ? 'input' : 'change', () => { if (id === 'api-failed-only') apiFailureOnly = false; renderApiInventory(); }));
byId('evidence-close').addEventListener('click', () => { byId('evidence-panel').hidden = true; });
byId('route-inspector-close').addEventListener('click', () => closeRouteInspector());
byId('route-inspector-fullscreen').addEventListener('click', toggleInspectorFullscreen);
byId('route-inspector-dialog').addEventListener('cancel', (event) => { event.preventDefault(); closeRouteInspector(); });
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && !byId('route-inspector').hidden) { event.preventDefault(); closeRouteInspector(); }
});
byId('route-inspector-copy').addEventListener('click', async () => {
  if (!inspectedRoute) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(inspectedRoute, null, 2));
    notify('Sanitized route diagnostics copied.');
  } catch (_) { notify('Clipboard unavailable. Download sanitized diagnostics instead.', true); }
});
byId('route-inspector-download').addEventListener('click', () => {
  if (inspectedRoute) downloadDiagnostics(inspectedRoute, 'portal-route-diagnostics.json');
});
document.querySelectorAll('[data-sort]').forEach((button) => button.addEventListener('click', () => { const key = button.dataset.sort; routeSort = {key, direction:routeSort.key === key ? -routeSort.direction : 1}; renderRows(); }));
document.querySelectorAll('[data-api-sort]').forEach((button) => button.addEventListener('click', () => { const key = button.dataset.apiSort; apiSort = {key, direction:apiSort.key === key ? -apiSort.direction : 1}; renderApiInventory(); }));
document.querySelectorAll('[data-resource-sort]').forEach((button) => button.addEventListener('click', () => { const key = button.dataset.resourceSort; resourceSort = {key, direction:resourceSort.key === key ? -resourceSort.direction : 1}; renderResourceDetails(); }));
document.querySelectorAll('[data-failed-sort]').forEach((button) => button.addEventListener('click', () => { const key = button.dataset.failedSort; failedSort = {key, direction:failedSort.key === key ? -failedSort.direction : 1}; renderFailedEndpoints(); }));
document.querySelectorAll('[data-issue-sort]').forEach((button) => button.addEventListener('click', () => { const key = button.dataset.issueSort; issueSort = {key, direction:issueSort.key === key ? -issueSort.direction : 1}; renderRequestIssues(); }));
byId('cancel-button').addEventListener('click', async () => {
  if (!activeScanId) return;
  const scanId = activeScanId, generation = scanGeneration;
  byId('cancel-button').disabled = true;
  try {
    await requestJson(`/api/scans/${encodeURIComponent(scanId)}/cancel`, {method:'POST'}, 'Cancel scan request');
    if (isCurrentScan(generation, scanId)) notify('Cancellation requested. The current route will finish safely.');
  }
  catch (error) { if (isCurrentScan(generation, scanId)) notify(error.message, true); }
  finally { if (isCurrentScan(generation, scanId)) byId('cancel-button').disabled = false; }
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (scanSubmissionPending || activeScanId) return;
  const generation = ++scanGeneration;
  clearReportResults();
  scanSubmissionPending = true;
  runButton.disabled = true;
  try {
  const buildCompatible = await verifyBuildIdentity();
  assertCurrentScan(generation);
  if (!buildCompatible) { notify('Dashboard and backend build identities differ. Reload the dashboard before starting a scan.', true); return; }
  if ([...document.querySelectorAll('.read-post-operation input[required]')].some((input) => !input.validity.valid)) byId('read-post-settings').open = true;
  if (!form.reportValidity()) return;
  let payload;
  try {
    payload = {target:byId('target').value.trim(),max_pages:Number(byId('pages').value),max_depth:Number(byId('depth').value),max_redirects:Number(byId('redirects').value),timeout_ms:Number(byId('timeout').value),total_timeout_ms:Number(byId('total-timeout').value),check_links:byId('links').checked,check_console:byId('console').checked,check_resources:byId('resources').checked,check_performance:byId('performance').checked,check_security_headers:byId('headers').checked,allow_subdomains:byId('subdomains').checked,allow_private_networks:byId('private-network').checked,allow_third_party_resources:byId('third-party-resources').checked,portal_hosts:splitList(byId('portal-hosts').value),resource_hosts:splitList(byId('resource-hosts').value),credential_hosts:splitList(byId('credential-hosts').value),query_parameter_policy:byId('query-policy').value,allowed_query_parameters:splitList(byId('query-parameters').value),slow_page_threshold_ms:Number(byId('slow-threshold').value),render_settle_ms:Number(byId('render-settle').value),max_navigation_actions:Number(byId('navigation-actions').value),max_discovery_scrolls:Number(byId('discovery-scrolls').value),authentication:authenticationPayload(),allow_mutations:false};
    const chosen = byId('browser-engine').value;
    if (['chromium', 'firefox', 'webkit'].includes(chosen)) payload.browser_engine = chosen;
    else payload.browser_product = chosen;
    payload.browser_fallback = byId('browser-fallback').checked;
    payload.check_accessibility = byId('accessibility').checked;
    payload.probe_timeout_ms = Number(byId('probe-timeout').value);
    payload.probe_retries = Number(byId('probe-retries').value);
    payload.min_request_interval_ms = Number(byId('probe-interval').value);
    payload.check_service_status = byId('service-status').checked;
    const assertionText = byId('assertions').value.trim();
    if (assertionText) {
      try { payload.assertions = JSON.parse(assertionText); }
      catch { throw new Error('Endpoint assertions must be a valid JSON array.'); }
      if (!Array.isArray(payload.assertions)) throw new Error('Supply an array of endpoint assertions.');
    }
    const profile = byId('monitoring-profile').value.trim();
    if (profile) {
      if (payload.authentication.mode !== 'none' || payload.credential_hosts.length) throw new Error('Use a monitoring profile on its own, without other credentials or credential hosts.');
      payload.monitoring_profile = profile;
    }
    payload.include_sitemap = payload.check_links && byId('include-sitemap').checked;
    payload.start_urls = payload.check_links ? byId('start-urls').value.split('\n').map((url) => url.trim()).filter(Boolean) : [];
    payload.network_settle_cap_ms = Number(byId('network-settle-cap').value);
    payload.shell_marker_grace_ms = Number(byId('shell-marker-grace').value);
    payload.ui_activation_timeout_ms = Number(byId('ui-activation-timeout').value);
    payload.menu_settle_ms = Number(byId('menu-settle').value);
    payload.reexplore_navigation_each_route = byId('reexplore-navigation').checked;
    payload.auto_allow_read_only_posts = byId('auto-read-posts').checked;
    payload.auto_allow_session_renewal = byId('auto-session-renewal').checked;
    payload.session_recovery_attempts = Number(byId('session-recovery-attempts').value);
    payload.approved_read_post_operations = approvedReadPostOperations();
    Object.assign(payload, phaseConfiguration());
    payload.large_resource_threshold_bytes = Number(byId('large-resource-threshold').value) * 1024;
    payload.large_image_threshold_bytes = Number(byId('large-image-threshold').value) * 1024;
    payload.large_js_threshold_bytes = Number(byId('large-js-threshold').value) * 1024;
    payload.large_css_font_threshold_bytes = Number(byId('large-css-font-threshold').value) * 1024;
    payload.min_observation_ms = Number(byId('min-observation').value);
    payload.network_quiet_ms = Number(byId('network-quiet').value);
  } catch (error) { notify(error.message, true); return; }
  clearTransientCredentials();
  runButton.disabled = true;
  runButton.querySelector('span').textContent = 'Validating…';
  startProgress(generation);
  try {
    const created = await requestJson('/api/scans', {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)}, 'Scan request');
    assertCurrentScan(generation);
    if (typeof created.scan_id !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(created.scan_id)) throw new Error('The server returned an invalid scan identity.');
    activeScanId = created.scan_id;
    const report = await pollScan(activeScanId, generation);
    if (!renderReport(report, {generation,scanId:created.scan_id})) return;
    const coverage = report.coverage || {};
    if (report.scan_status === 'FAILED' && report.authentication_status === 'FAILED') notify(FAILURE_TITLES[report.authentication_error?.category] || 'Authentication failed · 0 routes tested', true);
    else notify(`Execution finished · Coverage: ${coverage.coverage_status || coverage.scan_completeness || 'UNKNOWN'} · ${report.health_metrics?.validation_coverage?.validated ?? report.summary.routes_validated ?? report.pages} routes validated`);
  } catch (error) { if (isCurrentScan(generation) && !(error instanceof StaleScanResponse)) notify(error.message || 'Validation failed', true); }
  finally { if (isCurrentScan(generation)) { stopProgress(generation); runButton.disabled = buildIdentityMismatch; runButton.querySelector('span').textContent = 'Run validation'; } }
  } catch (error) { if (isCurrentScan(generation) && !(error instanceof StaleScanResponse)) notify(error.message || 'Validation failed', true); }
  finally { if (isCurrentScan(generation)) { scanSubmissionPending = false; runButton.disabled = buildIdentityMismatch || Boolean(activeScanId); } }
});

byId('download-button').addEventListener('click', () => {
  if (!lastReport) return;
  downloadDiagnostics(lastReport, `portal-validation-${lastReport.run_id}.json`);
});

setupScrollSync();
byId('authentication-hosts').addEventListener('input', updateAuthenticationConfigurationNote);
verifyBuildIdentity();
// Bounds and defaults come from the backend request model, never from markup.
const SCAN_SETTING_INPUTS = {max_pages:'pages',max_depth:'depth',max_redirects:'redirects',timeout_ms:'timeout',
  probe_timeout_ms:'probe-timeout',probe_retries:'probe-retries',min_request_interval_ms:'probe-interval',
  total_timeout_ms:'total-timeout',slow_page_threshold_ms:'slow-threshold',render_settle_ms:'render-settle',
  min_observation_ms:'min-observation',network_quiet_ms:'network-quiet',network_settle_cap_ms:'network-settle-cap',shell_marker_grace_ms:'shell-marker-grace',ui_activation_timeout_ms:'ui-activation-timeout',
  menu_settle_ms:'menu-settle',max_navigation_actions:'navigation-actions',max_discovery_scrolls:'discovery-scrolls',
  per_route_timeout_ms:'per-route-timeout',discovery_timeout_ms:'discovery-timeout',navigation_timeout_ms:'navigation-timeout',
  authentication_timeout_ms:'authentication-timeout',api_timeout_ms:'api-timeout',readiness_timeout_ms:'readiness-timeout',
  session_refresh_interval_ms:'session-refresh-interval',session_recovery_attempts:'session-recovery-attempts'};
const browserPicker = byId('browser-engine');
browserPicker.closest('details').addEventListener('toggle', async (event) => {
  if (!event.currentTarget.open) return;
  const note = byId('browser-inventory');
  try {
    const data = await requestJson('/api/browsers', {}, 'Browser discovery');
    const candidates = data.browsers.filter(b => b.mode === 'playwright');
    for (const b of candidates) {
      if (!['chromium','firefox','webkit','msedge','chrome','brave','opera','vivaldi'].includes(b.id)) continue;
      let option = Array.from(browserPicker.options).find(item => item.value === b.id);
      if (!option) {
        option = new Option(b.label, b.id);
        browserPicker.add(option);
      }
      option.textContent = b.label + ' · ' + b.rendering_engine + (b.headless ? '' : ' · unavailable');
    }
    const found = candidates.filter(b => b.headless).map(b => b.label);
    note.textContent = found.length ? 'Detected on scanner host · ' + found.join(', ') + '. Launch is verified at scan time.' :
      'No headless browser detected. Independent network probes can still run.';
  } catch {
    note.textContent = 'Inventory unavailable. The selected browser will be checked at launch.';
  }
});
requestJson('/api/scan-settings', {}, 'Scan settings request').then((data) => {
  for (const [name, id] of Object.entries(SCAN_SETTING_INPUTS)) {
    const setting = data.settings?.[name], input = byId(id);
    if (!setting || !input) continue;
    if (Number.isInteger(setting.minimum)) input.min = setting.minimum;
    if (Number.isInteger(setting.maximum)) input.max = setting.maximum; else input.removeAttribute('max');
    if (Number.isInteger(setting.default) && input.value === input.defaultValue) input.value = input.defaultValue = setting.default;
  }
  const capacity = data.deployment?.max_concurrent_scans;
  if (Number.isInteger(capacity) && capacity > 0) byId('concurrency-limit').max = capacity;
  for (const [name, id] of [['auto_allow_read_only_posts','auto-read-posts'],['auto_allow_session_renewal','auto-session-renewal'],['include_sitemap','include-sitemap']]) {
    const setting = data.settings?.[name];
    if (setting && typeof setting.default === 'boolean') byId(id).checked = setting.default;
  }
  const reexplore = data.settings?.reexplore_navigation_each_route;
  if (reexplore && typeof reexplore.default === 'boolean') byId('reexplore-navigation').checked = reexplore.default;
}).catch(() => notify('Scan setting defaults could not be loaded; the displayed defaults are used.', true));
requestJson('/api/auth-profiles', {}, 'Authentication profile request').then((data) => {
  profileNames = data.profiles || [];
  refreshProfiles = new Set(data.refresh_enabled_profiles || []);
  profileMessage = data.message || '';
  if (Number.isInteger(data.maximum_concurrent_scans) && data.maximum_concurrent_scans > 0) {
    byId('concurrency-limit').max = data.maximum_concurrent_scans;
    byId('concurrency-limit').placeholder = `Deployment default (${data.maximum_concurrent_scans})`;
  }
  renderAuthFields();
}).catch(() => renderAuthFields());
