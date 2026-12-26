'use strict';

// This view only reads aggregate evidence. It never starts a scan or edits a schedule.
(() => {
  const root = document.getElementById('synthetics');
  if (!root) return;
  const node = (tag, text = '') => {
    const el = document.createElement(tag);
    el.textContent = text;
    return el;
  };
  const percent = value => value == null ? 'Unknown' : value + '%';
  function table(headers, rows) {
    const wrap = node('div'), table = node('table'), head = table.createTHead().insertRow();
    wrap.className = 'synthetic-table';
    headers.forEach(label => head.append(node('th', label)));
    const body = table.createTBody();
    rows.forEach(values => {
      const row = body.insertRow();
      values.forEach(value => { row.insertCell().textContent = value ?? '—'; });
    });
    wrap.append(table);
    return wrap;
  }
  async function load(url) {
    const response = await fetch(url, {cache: 'no-store'});
    if (!response.ok) throw new Error();
    return response.json();
  }
  const panel = node('details'), title = node('summary', 'Synthetic monitoring');
  const toolbar = node('div'), picker = node('select'), refresh = node('button', 'Refresh history');
  picker.setAttribute('aria-label', 'Choose a monitor');
  refresh.type = 'button';
  toolbar.append(picker, refresh);
  const output = node('div');
  output.setAttribute('aria-live', 'polite');
  panel.append(title, toolbar, output);
  root.append(panel);
  let generation = 0;
  async function detail() {
    const current = ++generation;
    output.replaceChildren(node('p', 'Loading observations…'));
    try {
      const data = await load('/api/monitors/' + encodeURIComponent(picker.value));
      if (generation !== current) return;
      const stats = data.summary;
      output.replaceChildren(node('h3', data.name + ' · ' + data.status),
        node('p', 'Availability ' + percent(stats.availability_percent) + ' · Coverage ' + percent(stats.coverage_percent) +
          ' · ' + stats.observed + ' conclusive observations in the last ' + stats.samples +
          ' runs. Restricted and unknown runs are excluded from availability.'));
      if (data.incidents.length) {
        output.append(node('h4', 'Incidents'), table(['Type', 'Opened (UTC)', 'Resolved (UTC)'],
          data.incidents.map(i => [i.kind, i.opened, i.resolved || 'Open'])));
      }
      if (data.endpoints.length) {
        output.append(node('h4', 'Endpoints and assertions'), table(
          ['Observed check', 'Latest result', 'HTTP', 'Time (ms)', 'Passed / tested', 'Untested'],
          data.endpoints.map(({latest: e, passed, tested, untested}) =>
            [[e.kind, e.method, e.endpoint].filter(Boolean).join(' '), e.outcome, e.status, e.response_ms,
              passed + ' / ' + tested, untested])));
      }
      output.append(node('h4', 'Availability history'), table(
        ['Finished (UTC)', 'Result', 'Connectivity', 'Application', 'Access', 'Run (ms)'],
        data.history.map(h => [h.finished, h.state, h.connectivity, h.application, h.access, h.duration_ms])));
    } catch {
      if (generation === current) output.replaceChildren(node('p', 'Monitor history is unavailable.'));
    }
  }
  panel.addEventListener('toggle', () => { if (panel.open) detail(); });
  refresh.addEventListener('click', detail);
  picker.addEventListener('change', detail);
  load('/api/monitors').then(data => {
    if (!data.enabled || !data.monitors?.length) return;
    for (const entry of data.monitors) picker.append(new Option(entry.name, entry.name));
    title.textContent += ' · ' + data.monitors.length + ' configured';
    root.hidden = false;
  }).catch(() => {
    root.hidden = false;
    root.replaceChildren(node('p', 'Unable to retrieve synthetic monitoring status.'));
  });
})();
