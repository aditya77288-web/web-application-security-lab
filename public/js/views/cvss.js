import { calculateCvss } from '../api.js';
import { clear, el } from '../dom.js';
import { severityClass } from '../format.js';
import { copyText, showToast } from '../toast.js';

const METRIC_GROUPS = [
  {
    key: 'AV',
    title: 'Attack Vector',
    options: [
      ['N', 'Network'],
      ['A', 'Adjacent'],
      ['L', 'Local'],
      ['P', 'Physical'],
    ],
  },
  {
    key: 'AC',
    title: 'Attack Complexity',
    options: [
      ['L', 'Low'],
      ['H', 'High'],
    ],
  },
  {
    key: 'PR',
    title: 'Privileges Required',
    options: [
      ['N', 'None'],
      ['L', 'Low'],
      ['H', 'High'],
    ],
  },
  {
    key: 'UI',
    title: 'User Interaction',
    options: [
      ['N', 'None'],
      ['R', 'Required'],
    ],
  },
  {
    key: 'S',
    title: 'Scope',
    options: [
      ['U', 'Unchanged'],
      ['C', 'Changed'],
    ],
  },
  {
    key: 'C',
    title: 'Confidentiality',
    options: [
      ['N', 'None'],
      ['L', 'Low'],
      ['H', 'High'],
    ],
  },
  {
    key: 'I',
    title: 'Integrity',
    options: [
      ['N', 'None'],
      ['L', 'Low'],
      ['H', 'High'],
    ],
  },
  {
    key: 'A',
    title: 'Availability',
    options: [
      ['N', 'None'],
      ['L', 'Low'],
      ['H', 'High'],
    ],
  },
];

const REFERENCE_PRESETS = [
  ['SQLi / RCE example (9.8)', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
  ['Reflected XSS example (6.1)', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'],
  ['Auth IDOR example (8.1)', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N'],
  ['No impact (0.0)', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'],
];

export function renderCvssView(container, actions = {}) {
  clear(container);

  const metrics = {
    AV: 'N',
    AC: 'L',
    PR: 'N',
    UI: 'N',
    S: 'U',
    C: 'N',
    I: 'N',
    A: 'N',
  };

  let lastResult = null;
  const optionButtons = new Map();

  const headerPanel = el('section', 'glass-plane');
  headerPanel.append(
    el('h1', 'section-title', 'CVSS 3.1 Base Score Calculator'),
    el(
      'p',
      'section-desc',
      'Official FIRST CVSS v3.1 server-side calculation engine with exact Roundup math, vector parsing, and manual review guidance.'
    )
  );

  const parseRow = el('div', 'toolbar-row');
  const vectorInput = el('input', 'field-input field-mono');
  vectorInput.type = 'text';
  vectorInput.placeholder = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
  vectorInput.setAttribute('aria-label', 'Parse CVSS 3.1 vector string');

  const parseBtn = el('button', 'btn btn-glass', 'Parse Vector');
  parseBtn.type = 'button';
  parseRow.append(vectorInput, parseBtn);

  const presetsRow = el('div', 'preset-row mt-sm');
  presetsRow.append(el('span', 'preset-label', 'Reference vectors:'));
  for (const [label, vec] of REFERENCE_PRESETS) {
    const btn = el('button', 'btn btn-glass btn-xs', label);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      vectorInput.value = vec;
      runCalculation(vec);
    });
    presetsRow.append(btn);
  }

  const errorLine = el('p', 'form-feedback mt-sm');
  errorLine.id = 'cvss-vector-error';
  errorLine.setAttribute('role', 'alert');
  errorLine.setAttribute('aria-live', 'polite');

  headerPanel.append(parseRow, presetsRow, errorLine);

  const layout = el('div', 'cvss-layout');

  // Left: 8 Base metric selectors
  const metricsPanel = el('section', 'glass-plane');
  metricsPanel.append(el('h2', 'section-title', 'Base Metrics'));
  const groupsWrap = el('div', 'cvss-groups mt-md');

  for (const group of METRIC_GROUPS) {
    const row = el('div', 'cvss-group');
    const titleId = `cvss-group-${group.key.toLowerCase()}`;
    row.setAttribute('role', 'group');
    row.setAttribute('aria-labelledby', titleId);
    const labelWrap = el('div', 'cvss-group-label');
    const groupTitle = el('span', 'cvss-group-title', group.title);
    groupTitle.id = titleId;
    labelWrap.append(
      groupTitle,
      el('span', 'cvss-group-code', group.key)
    );

    const optsWrap = el('div', 'cvss-options');
    const btnMap = new Map();
    for (const [code, label] of group.options) {
      const btn = el('button', 'cvss-opt-btn', `${label} (${code})`);
      btn.type = 'button';
      btn.setAttribute('aria-pressed', String(metrics[group.key] === code));
      btn.addEventListener('click', () => {
        metrics[group.key] = code;
        syncButtons();
        runCalculation(metrics);
      });
      btnMap.set(code, btn);
      optsWrap.append(btn);
    }
    optionButtons.set(group.key, btnMap);
    row.append(labelWrap, optsWrap);
    groupsWrap.append(row);
  }
  metricsPanel.append(groupsWrap);

  // Right: Score Orb & Breakdown
  const scorePanel = el('aside', 'glass-plane cvss-score-panel');
  const orb = el('div', 'cvss-orb orb-informational');
  const scoreNum = el('span', 'cvss-score-num', '0.0');
  const scoreSev = el('span', 'cvss-score-sev sev-info', 'Informational');
  orb.append(scoreNum, scoreSev);

  const vectorBox = el('code', 'cvss-vector-box', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
  const breakdownGrid = el('div', 'cvss-breakdown');
  const calcNote = el('p', 'field-hint', '');

  const actionsStack = el('div', 'cvss-actions-stack');
  const copyBtn = el('button', 'btn btn-glass btn-sm', 'Copy Vector');
  copyBtn.type = 'button';
  copyBtn.addEventListener('click', () => {
    if (lastResult?.vector) copyText(lastResult.vector, 'CVSS 3.1 vector copied');
  });

  const useBtn = el('button', 'btn btn-luminous btn-sm', 'Use in New Finding');
  useBtn.type = 'button';
  useBtn.addEventListener('click', () => {
    if (!lastResult) return;
    actions.onCreateFindingWithCvss?.({
      cvssVector: lastResult.vector,
      severity: lastResult.severity,
      score: lastResult.baseScore,
    });
  });

  actionsStack.append(useBtn, copyBtn);

  const reviewNotice = el(
    'div',
    'notice-strip',
    'Manual review reminder: Base scores measure intrinsic technical characteristics, not confirmed exploitability. Never assign a fabricated score to provisional or inconclusive findings.'
  );

  scorePanel.append(orb, vectorBox, breakdownGrid, calcNote, actionsStack, reviewNotice);

  layout.append(metricsPanel, scorePanel);
  container.append(headerPanel, layout);

  function syncButtons() {
    for (const [key, btnMap] of optionButtons.entries()) {
      for (const [code, btn] of btnMap.entries()) {
        const active = metrics[key] === code;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-pressed', String(active));
      }
    }
  }

  function renderResult(result) {
    lastResult = result;
    if (result.metrics) {
      Object.assign(metrics, result.metrics);
      syncButtons();
    }
    vectorInput.value = result.vector;
    vectorBox.textContent = result.vector;
    scoreNum.textContent = Number(result.baseScore).toFixed(1);
    scoreSev.textContent = result.severity;
    scoreSev.className = `cvss-score-sev ${severityClass(result.severity)}`;
    orb.className = `cvss-orb orb-${String(result.severity).toLowerCase()}`;

    const bd = result.breakdown || {};
    const cells = [
      ['Impact Sub-Score', bd.impactSubScore],
      ['Exploitability', bd.exploitabilitySubScore],
      ['ISS Base', bd.impactSubScoreBase],
      ['Scope Mult.', `${bd.scopeMultiplier ?? 1}x`],
      ['AV / AC Weight', `${bd.attackVectorWeight ?? 0} / ${bd.attackComplexityWeight ?? 0}`],
      ['PR / UI Weight', `${bd.privilegesRequiredWeight ?? 0} / ${bd.userInteractionWeight ?? 0}`],
    ];
    breakdownGrid.replaceChildren(
      ...cells.map(([label, val]) => {
        const cell = el('div', 'cvss-metric-cell');
        cell.append(el('div', 'fact-label', label), el('div', 'fact-val', String(val ?? '—')));
        return cell;
      })
    );
    calcNote.textContent = bd.note || '';
  }

  async function runCalculation(input) {
    errorLine.textContent = '';
    vectorInput.removeAttribute('aria-invalid');
    vectorInput.removeAttribute('aria-describedby');
    try {
      const result = await calculateCvss(input);
      renderResult(result);
    } catch (err) {
      errorLine.textContent = `Error: ${err?.message || 'Invalid CVSS 3.1 vector or metrics.'}`;
      vectorInput.setAttribute('aria-invalid', 'true');
      vectorInput.setAttribute('aria-describedby', errorLine.id);
      showToast('CVSS calculation failed', 'error');
    }
  }

  parseBtn.addEventListener('click', () => {
    const raw = vectorInput.value.trim();
    if (!raw) {
      errorLine.textContent = 'Error: Enter a CVSS:3.1/... vector string to parse.';
      vectorInput.setAttribute('aria-invalid', 'true');
      vectorInput.setAttribute('aria-describedby', errorLine.id);
      vectorInput.focus();
      return;
    }
    runCalculation(raw);
  });

  vectorInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      parseBtn.click();
    }
  });

  syncButtons();
  runCalculation(metrics);
}
