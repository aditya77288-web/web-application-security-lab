function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (typeof text === 'string') node.textContent = text;
  return node;
}

function setupTabs() {
  const buttons = document.querySelectorAll('.tab-btn');
  const panels = document.querySelectorAll('.tab-panel');

  buttons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      buttons.forEach((b) => b.classList.toggle('is-active', b === btn));
      panels.forEach((p) => p.classList.toggle('is-active', p.id === `tab-${target}`));
    });
  });
}

function renderOverview(data) {
  document.getElementById('lab-title').textContent = data.title;
  document.getElementById('lab-subtitle').textContent = data.subtitle;
  document.getElementById('auth-notice').textContent = data.authorizationNotice;

  const metaGrid = document.getElementById('meta-grid');
  metaGrid.replaceChildren();
  const metaEntries = [
    ['Prepared By', data.metadata.preparedBy],
    ['Assessment Date', data.metadata.assessmentDate],
    ['Target', data.metadata.target],
    ['Status', data.metadata.status],
  ];
  for (const [label, value] of metaEntries) {
    const item = el('div', 'meta-item');
    item.append(el('div', 'meta-label', label), el('div', 'meta-value', value));
    metaGrid.append(item);
  }

  const execSummary = document.getElementById('exec-summary');
  execSummary.replaceChildren();
  for (const paragraph of data.executiveSummary) {
    execSummary.append(el('p', '', paragraph));
  }

  const findingsList = document.getElementById('findings-list');
  findingsList.replaceChildren();
  for (const f of data.findings) {
    const card = el('article', `finding-card${f.id === 'T-02' ? ' is-neutral' : ''}`);
    const header = el('div', 'finding-header');
    header.append(
      el('h3', '', `${f.id}: ${f.title}`),
      el('span', `badge ${f.id === 'F-01' ? 'badge-warn' : 'badge-neutral'}`, f.severity)
    );

    const meta = el('div', 'finding-meta');
    for (const [k, v] of [
      ['Component', f.component],
      ['Status', f.status],
      ['Confidence', f.confidence],
      ['Evidence', f.evidence],
    ]) {
      const cell = el('div');
      const strong = el('strong', '', k);
      cell.append(strong, document.createTextNode(v));
      meta.append(cell);
    }

    const desc = el('p', '', f.description);
    const recLabel = el('strong', '', 'Recommended Remediation');
    const recList = el('ul');
    for (const step of f.remediation) {
      recList.append(el('li', '', step));
    }

    card.append(header, meta, desc, recLabel, recList);
    findingsList.append(card);
  }

  const matrixBody = document.getElementById('test-matrix-body');
  matrixBody.replaceChildren();
  for (const row of data.testMatrix) {
    const tr = el('tr');
    tr.append(
      el('td', '', row.test),
      el('td', '', row.observedResponse),
      el('td', '', row.interpretation)
    );
    matrixBody.append(tr);
  }

  const objectivesList = document.getElementById('objectives-list');
  objectivesList.replaceChildren(...data.objectives.map((t) => el('li', '', t)));

  const retestList = document.getElementById('retest-list');
  retestList.replaceChildren(...data.retestPlan.map((t) => el('li', '', t)));

  const toolsBody = document.getElementById('tools-body');
  toolsBody.replaceChildren();
  for (const t of data.toolsTable) {
    const tr = el('tr');
    tr.append(el('td', '', t.tool), el('td', '', t.purpose));
    toolsBody.append(tr);
  }

  const limitationsList = document.getElementById('limitations-list');
  limitationsList.replaceChildren(...data.limitations.map((t) => el('li', '', t)));

  const reportingLanguage = document.getElementById('reporting-language');
  reportingLanguage.replaceChildren(...data.preferredLanguage.map((q) => el('blockquote', '', q)));
}

function buildResultBox(label, result, kind) {
  const box = el('div', `result-box ${kind === 'unsafe' ? 'is-unsafe' : 'is-safe'}`);
  const title = el('div', 'result-title');
  title.append(
    el('span', '', label),
    el('span', `badge ${kind === 'unsafe' ? 'badge-error' : 'badge-ok'}`, kind === 'unsafe' ? 'Concatenated' : 'Parameterized')
  );

  const pre = el('pre', 'sql-pre', result.query);
  box.append(title, pre);

  if (kind === 'safe' && typeof result.parameter === 'string') {
    box.append(el('p', 'result-detail', `Bound parameter: ${JSON.stringify(result.parameter)}`));
  }

  if (result.error) {
    box.append(el('p', 'result-detail', result.error));
  } else {
    box.append(el('p', 'result-detail', `Returned rows: ${JSON.stringify(result.rows)}`));
  }

  box.append(el('p', 'muted', result.note));
  return box;
}

function renderInteractiveResult(data) {
  const container = document.getElementById('interactive-result');
  container.replaceChildren(
    buildResultBox('Unsafe Query (string concatenation)', data.unsafe, 'unsafe'),
    buildResultBox('Safe Query (parameterized)', data.safe, 'safe')
  );
}

async function runSqlComparison(username) {
  const response = await fetch('/api/sql-demo', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username }),
  });
  if (!response.ok) {
    const err = await response.json().catch(() => ({ error: 'Request failed' }));
    const container = document.getElementById('interactive-result');
    container.replaceChildren(el('p', 'result-detail', err.error || 'Unable to run query comparison.'));
    return;
  }
  const data = await response.json();
  renderInteractiveResult(data);
}

function renderDefaultRuns(data) {
  const container = document.getElementById('default-runs');
  container.replaceChildren();
  for (const run of data.runs) {
    const group = el('div', 'run-group');
    group.append(el('h3', '', `${run.label}: ${JSON.stringify(run.input)}`));
    const grid = el('div', 'comparison-grid');
    grid.append(
      buildResultBox('Unsafe Query', run.unsafe, 'unsafe'),
      buildResultBox('Safe Query', run.safe, 'safe')
    );
    group.append(grid);
    container.append(group);
  }
  document.getElementById('demo-conclusion').textContent = `Conclusion: ${data.conclusion}`;
}

function setupLightbox() {
  const dialog = document.getElementById('lightbox-dialog');
  const closeBtn = document.getElementById('lightbox-close');
  closeBtn.addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) dialog.close();
  });
}

function openLightbox(item) {
  const dialog = document.getElementById('lightbox-dialog');
  document.getElementById('lightbox-title').textContent = item.title;
  document.getElementById('lightbox-subtitle').textContent = item.displayName;
  const img = document.getElementById('lightbox-image');
  img.src = item.url;
  img.alt = item.title;
  document.getElementById('lightbox-caption').textContent = `${item.summary} ${item.interpretation}`;
  dialog.showModal();
}

function badgeClassForStatus(kind) {
  if (kind === 'error') return 'badge-error';
  if (kind === 'ok' || kind === 'safe') return 'badge-ok';
  return 'badge-neutral';
}

function renderEvidence(data) {
  const grid = document.getElementById('evidence-grid');
  grid.replaceChildren();
  for (const item of data.items) {
    const card = el('article', 'evidence-card');
    const thumbBtn = el('button', 'evidence-thumb-btn');
    thumbBtn.type = 'button';
    thumbBtn.setAttribute('aria-label', `Inspect ${item.title}`);
    const img = el('img');
    img.src = item.url;
    img.alt = item.title;
    img.loading = 'lazy';
    thumbBtn.append(img);
    thumbBtn.addEventListener('click', () => openLightbox(item));

    const body = el('div', 'evidence-body');
    const top = el('div', 'finding-header');
    top.append(
      el('h3', '', item.title),
      el('span', `badge ${badgeClassForStatus(item.statusKind)}`, item.status)
    );
    body.append(
      top,
      el('div', 'evidence-req', item.request),
      el('p', '', item.summary),
      el('p', 'evidence-interp', item.interpretation)
    );

    card.append(thumbBtn, body);
    grid.append(card);
  }
}

async function init() {
  setupTabs();
  setupLightbox();

  const [overviewRes, evidenceRes, demoRes] = await Promise.all([
    fetch('/api/overview'),
    fetch('/api/evidence'),
    fetch('/api/sql-demo'),
  ]);

  if (overviewRes.ok) renderOverview(await overviewRes.json());
  if (evidenceRes.ok) renderEvidence(await evidenceRes.json());
  if (demoRes.ok) renderDefaultRuns(await demoRes.json());

  const input = document.getElementById('username-input');
  const form = document.getElementById('sql-demo-form');
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    runSqlComparison(input.value);
  });

  document.querySelectorAll('.preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      input.value = btn.dataset.input || '';
      runSqlComparison(input.value);
    });
  });

  runSqlComparison(input.value);
}

init().catch((err) => {
  console.error('Failed to initialize Web Application Security Lab:', err);
});
