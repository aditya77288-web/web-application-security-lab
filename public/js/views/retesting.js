import {
  createRetest,
  fetchEvidenceTextPreview,
  fetchRetestDetail,
  transitionRetestStatus,
} from '../api.js';
import { clear, el } from '../dom.js';
import { formatShortDate, formatTimestamp, severityClass } from '../format.js';
import { closeModal, openModal } from '../modal.js';
import { showToast } from '../toast.js';

function resultClass(result) {
  if (result === 'Successfully Remediated') return 'retest-result-ok';
  if (result === 'Vulnerability Still Present') return 'retest-result-bad';
  if (result === 'Partially Remediated') return 'retest-result-warn';
  return 'retest-result-info';
}

function makeField(labelText, control, { full = false, hint = '' } = {}) {
  const wrap = el('div', `form-field${full ? ' span-full' : ''}`);
  const label = el('label', 'form-label', labelText);
  if (control.id) label.htmlFor = control.id;
  wrap.append(label, control);
  if (hint) wrap.append(el('p', 'field-hint', hint));
  return wrap;
}

function makeSelect(id, options, selectedValue = '') {
  const sel = el('select', 'field-select is-full');
  sel.id = id;
  for (const entry of options) {
    const val = typeof entry === 'string' ? entry : entry.value;
    const label = typeof entry === 'string' ? entry : entry.label;
    const opt = el('option', '', label);
    opt.value = val;
    if (val === selectedValue) opt.selected = true;
    sel.append(opt);
  }
  return sel;
}

function makeTextarea(id, placeholder = '', value = '') {
  const ta = el('textarea', 'field-textarea');
  ta.id = id;
  ta.placeholder = placeholder;
  ta.value = value;
  return ta;
}

export function openCreateRetestModal({ findings, evidenceItems, reference, prefillFindingId = '', onSaved }) {
  if (findings.length === 0) {
    showToast('Record a finding before logging a retest.', 'error');
    return;
  }

  const form = el('form', 'form-grid');
  form.noValidate = true;

  const findingSelect = makeSelect(
    'rt-finding',
    findings.map((f) => ({ value: f.id, label: `${f.id} — ${f.title} (${f.status})` })),
    prefillFindingId || findings[0].id
  );

  const dateInput = el('input', 'field-input is-full');
  dateInput.id = 'rt-date';
  dateInput.type = 'date';
  dateInput.value = new Date().toISOString().slice(0, 10);

  const resultSelect = makeSelect(
    'rt-result',
    reference?.retestResults || [
      'Vulnerability Still Present',
      'Successfully Remediated',
      'Partially Remediated',
      'Inconclusive',
    ],
    'Inconclusive'
  );

  const targetStatusSelect = makeSelect('rt-target-status', [{ value: '', label: 'Keep current finding status' }], '');

  const rebuildAllowedTransitions = () => {
    const selectedFinding = findings.find((f) => f.id === findingSelect.value);
    const allowed = selectedFinding
      ? reference?.allowedFindingTransitions?.[selectedFinding.status] || []
      : [];
    clear(targetStatusSelect);
    targetStatusSelect.append(
      Object.assign(el('option', '', `Keep current (${selectedFinding?.status || '—'})`), { value: '' })
    );
    for (const st of allowed) {
      targetStatusSelect.append(Object.assign(el('option', '', `Transition → ${st}`), { value: st }));
    }
  };
  findingSelect.addEventListener('change', rebuildAllowedTransitions);
  rebuildAllowedTransitions();

  const evOptions = [
    { value: '', label: 'None selected' },
    ...evidenceItems.map((e) => ({ value: e.id, label: `${e.id} — ${e.title}` })),
  ];
  const beforeEvSelect = makeSelect('rt-before-ev', evOptions, '');
  const afterEvSelect = makeSelect('rt-after-ev', evOptions, '');

  const remediationInput = makeTextarea('rt-remediation', 'Describe the engineering fix or mitigation applied.');
  const origReqInput = makeTextarea('rt-orig-req', 'Original HTTP request / payload sent before fix.');
  const origResInput = makeTextarea('rt-orig-res', 'Original HTTP response / behavior observed before fix.');
  const retestReqInput = makeTextarea('rt-new-req', 'Exact HTTP request / payload replayed during retest.');
  const retestResInput = makeTextarea('rt-new-res', 'Observed HTTP response / behavior during retest.');
  const verificationInput = makeTextarea(
    'rt-verification',
    'Documented verification proof explaining why the issue is or is not resolved (required for Successfully Remediated).'
  );
  const notesInput = makeTextarea('rt-notes', 'Additional tester notes, caveats, or follow-up steps.');

  const evidenceWarning = el(
    'div',
    'notice-strip span-full',
    'Policy: A response change alone does not prove remediation. Marking "Successfully Remediated" requires both linked after-test evidence and documented verification details.'
  );
  const errorLine = el('p', 'form-feedback span-full');
  errorLine.id = 'rt-form-error';
  errorLine.setAttribute('role', 'alert');
  errorLine.setAttribute('aria-live', 'polite');

  form.append(
    makeField('Finding to Retest *', findingSelect, { full: true }),
    makeField('Retest Date', dateInput),
    makeField('Retest Result *', resultSelect),
    makeField('Before-Test Evidence', beforeEvSelect),
    makeField('After-Test Evidence', afterEvSelect),
    makeField('Optional Lifecycle Transition', targetStatusSelect, {
      full: true,
      hint: 'Controlled transitions only: Open → In Remediation → Retest Pending → Verified Fixed.',
    }),
    makeField('Remediation Performed', remediationInput, { full: true }),
    makeField('Original Request (Before)', origReqInput),
    makeField('Retest Request (After)', retestReqInput),
    makeField('Original Response (Before)', origResInput),
    makeField('Retest Response (After)', retestResInput),
    makeField('Verification Details', verificationInput, { full: true }),
    makeField('Tester Notes', notesInput, { full: true }),
    evidenceWarning,
    errorLine
  );

  const cancelBtn = el('button', 'btn btn-glass btn-sm', 'Cancel');
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', () => closeModal());

  const saveBtn = el('button', 'btn btn-luminous btn-sm', 'Save Retest Record');
  saveBtn.type = 'button';

  const clearInvalid = () => {
    for (const ctrl of [afterEvSelect, verificationInput]) {
      ctrl.removeAttribute('aria-invalid');
      ctrl.removeAttribute('aria-describedby');
    }
  };

  const handleSubmit = async (event) => {
    event?.preventDefault();
    errorLine.textContent = '';
    clearInvalid();

    const payload = {
      findingId: findingSelect.value,
      retestDate: dateInput.value || null,
      retestResult: resultSelect.value,
      beforeEvidenceId: beforeEvSelect.value || null,
      afterEvidenceId: afterEvSelect.value || null,
      remediationPerformed: remediationInput.value.trim(),
      originalRequest: origReqInput.value.trim(),
      originalResponse: origResInput.value.trim(),
      retestRequest: retestReqInput.value.trim(),
      retestResponse: retestResInput.value.trim(),
      verificationDetails: verificationInput.value.trim(),
      testerNotes: notesInput.value.trim(),
      targetStatus: targetStatusSelect.value || undefined,
    };

    if (payload.retestResult === 'Successfully Remediated') {
      if (!payload.afterEvidenceId) {
        errorLine.textContent = 'Error: After-test evidence is required to record Successfully Remediated.';
        afterEvSelect.setAttribute('aria-invalid', 'true');
        afterEvSelect.setAttribute('aria-describedby', errorLine.id);
        afterEvSelect.focus();
        return;
      }
      if (payload.beforeEvidenceId && payload.beforeEvidenceId === payload.afterEvidenceId) {
        errorLine.textContent = 'Error: After-test evidence must be distinct from before-test evidence.';
        afterEvSelect.setAttribute('aria-invalid', 'true');
        afterEvSelect.setAttribute('aria-describedby', errorLine.id);
        afterEvSelect.focus();
        return;
      }
      if (payload.verificationDetails.length < 10) {
        errorLine.textContent = 'Error: Provide at least 10 characters of verification details.';
        verificationInput.setAttribute('aria-invalid', 'true');
        verificationInput.setAttribute('aria-describedby', errorLine.id);
        verificationInput.focus();
        return;
      }
    }

    saveBtn.disabled = true;
    saveBtn.textContent = 'Saving...';
    try {
      const saved = await createRetest(payload);
      showToast(`Recorded retest ${saved.id}`);
      closeModal();
      await onSaved?.(saved);
    } catch (err) {
      errorLine.textContent = `Error: ${err?.message || 'Unable to save retest record.'}`;
      saveBtn.disabled = false;
      saveBtn.textContent = 'Save Retest Record';
    }
  };

  form.addEventListener('submit', handleSubmit);
  saveBtn.addEventListener('click', handleSubmit);

  openModal({
    title: 'Create Retest Record',
    subtitle: 'Document before/after evidence, request/response comparison, and controlled finding verification.',
    bodyNodes: [form],
    footerNodes: [cancelBtn, saveBtn],
    size: 'wide',
  });
}

function buildEvidencePreviewNode(ev) {
  if (!ev) return el('p', 'field-hint', 'No evidence attached.');
  const wrap = el('div', 'detail-section');
  wrap.append(el('span', 'field-mono cell-sub', `${ev.id} · ${ev.title}`));
  if (ev.mimeType.startsWith('image/')) {
    const img = el('img', 'compare-media');
    img.src = ev.viewUrl;
    img.alt = ev.title;
    img.referrerPolicy = 'no-referrer';
    wrap.append(img);
  } else {
    const pre = el('pre', 'code-block', 'Loading text evidence...');
    wrap.append(pre);
    fetchEvidenceTextPreview(ev.viewUrl)
      .then((t) => {
        pre.textContent = t;
      })
      .catch(() => {
        pre.textContent = 'Preview unavailable.';
      });
  }
  return wrap;
}

export async function openRetestDetailModal(id, { reference, onRefresh }) {
  try {
    const detail = await fetchRetestDetail(id);
    const bodyNodes = [];

    const summaryGrid = el('div', 'detail-grid');
    for (const [label, value] of [
      ['Retest ID', detail.id],
      ['Finding', `${detail.findingId} — ${detail.findingTitle || ''}`],
      ['Assessment', detail.assessmentName || detail.assessmentId],
      ['Retest Date', formatShortDate(detail.retestDate)],
      ['Original Status', detail.originalStatus],
      ['Current Finding Status', detail.currentFindingStatus || detail.originalStatus],
      ['Retest Result', detail.retestResult],
      ['Final Outcome', detail.finalOutcome],
    ]) {
      const cell = el('div');
      cell.append(el('div', 'fact-label', label), el('div', 'fact-val', value));
      summaryGrid.append(cell);
    }
    bodyNodes.push(summaryGrid);

    // Side-by-side Before-and-After Comparison
    const compareGrid = el('div', 'compare-grid');

    const beforePane = el('div', 'compare-pane pane-before');
    beforePane.append(
      Object.assign(el('div', 'compare-pane-head'), {}),
      el('div', 'detail-section', '')
    );
    const bHead = beforePane.firstChild;
    bHead.append(
      el('h4', 'compare-pane-title', 'Before (Original Finding)'),
      el('span', `state-text ${severityClass(detail.findingSeverity)}`, detail.findingSeverity || 'Finding')
    );
    const bBody = beforePane.lastChild;
    bBody.append(
      el('div', 'fact-label', 'Original Reproduction Steps'),
      el('p', 'detail-pre', detail.finding?.reproductionSteps || 'Not documented.'),
      el('div', 'fact-label', 'Original Request'),
      el('pre', 'code-block', detail.originalRequest || 'No request text recorded.'),
      el('div', 'fact-label', 'Original Response'),
      el('pre', 'code-block', detail.originalResponse || 'No response text recorded.'),
      el('div', 'fact-label', 'Before-Test Evidence'),
      buildEvidencePreviewNode(detail.beforeEvidence)
    );

    const isFixed = detail.retestResult === 'Successfully Remediated';
    const afterPane = el('div', `compare-pane ${isFixed ? 'pane-after-ok' : 'pane-after'}`);
    const aHead = el('div', 'compare-pane-head');
    aHead.append(
      el('h4', 'compare-pane-title', 'After (Retest Verification)'),
      el('span', `state-text ${resultClass(detail.retestResult)}`, detail.retestResult)
    );
    const aBody = el('div', 'detail-section');
    aBody.append(
      el('div', 'fact-label', 'Remediation Performed'),
      el('p', 'detail-pre', detail.remediationPerformed || 'Not documented.'),
      el('div', 'fact-label', 'Retest Request'),
      el('pre', 'code-block', detail.retestRequest || 'No request text recorded.'),
      el('div', 'fact-label', 'Retest Response'),
      el('pre', 'code-block', detail.retestResponse || 'No response text recorded.'),
      el('div', 'fact-label', 'After-Test Evidence'),
      buildEvidencePreviewNode(detail.afterEvidence)
    );
    afterPane.append(aHead, aBody);

    compareGrid.append(beforePane, afterPane);
    bodyNodes.push(compareGrid);

    if (detail.verificationDetails) {
      const s = el('div', 'detail-section');
      s.append(el('h4', '', 'Verification Details'), el('p', 'detail-pre', detail.verificationDetails));
      bodyNodes.push(s);
    }
    if (detail.testerNotes) {
      const s = el('div', 'detail-section');
      s.append(el('h4', '', 'Tester Notes'), el('p', 'detail-pre', detail.testerNotes));
      bodyNodes.push(s);
    }

    // Controlled Lifecycle Transition Panel
    const currentStatus = detail.currentFindingStatus || detail.originalStatus;
    const allowedNext = reference?.allowedFindingTransitions?.[currentStatus] || [];
    if (allowedNext.length > 0) {
      const transSection = el('div', 'detail-section');
      transSection.append(el('h4', '', `Transition Finding Status (${currentStatus} → ...)`));
      const row = el('div', 'toolbar-row');
      const statusSel = makeSelect('rt-tr-status', allowedNext, allowedNext[0]);
      statusSel.setAttribute('aria-label', 'Target finding status');
      const notesIn = el('input', 'field-input');
      notesIn.type = 'text';
      notesIn.setAttribute('aria-label', 'Verification note');
      notesIn.placeholder = 'Verification note recorded in immutable lifecycle log...';
      const applyBtn = el('button', 'btn btn-luminous btn-sm', 'Apply Transition');
      applyBtn.type = 'button';
      const errLine = el('p', 'form-feedback');
      errLine.setAttribute('aria-live', 'polite');

      applyBtn.addEventListener('click', async () => {
        errLine.textContent = '';
        applyBtn.disabled = true;
        try {
          await transitionRetestStatus(detail.id, {
            status: statusSel.value,
            verificationNotes: notesIn.value.trim(),
          });
          showToast(`${detail.findingId} transitioned to ${statusSel.value}`);
          closeModal();
          await onRefresh?.();
        } catch (err) {
          errLine.textContent = err?.message || 'Transition rejected.';
          applyBtn.disabled = false;
        }
      });

      row.append(statusSel, notesIn, applyBtn);
      transSection.append(row, errLine);
      bodyNodes.push(transSection);
    }

    // Immutable status history timeline
    const histSection = el('div', 'detail-section');
    histSection.append(el('h4', '', `Finding Lifecycle History (${(detail.statusHistory || []).length})`));
    const histList = el('ul', 'history-list');
    for (const h of detail.statusHistory || []) {
      const li = el('li', 'history-item');
      const head = el('div', 'history-head');
      head.append(
        el('span', '', h.previousStatus ? `${h.previousStatus} → ${h.newStatus}` : `Initial → ${h.newStatus}`),
        el('span', 'history-meta', formatTimestamp(h.createdAt))
      );
      li.append(head);
      if (h.retestId) li.append(el('span', 'history-meta', `Retest: ${h.retestId}`));
      if (h.verificationNotes) li.append(el('p', 'detail-pre', h.verificationNotes));
      histList.append(li);
    }
    histSection.append(histList);
    bodyNodes.push(histSection);

    const doneBtn = el('button', 'btn btn-luminous btn-sm', 'Done');
    doneBtn.type = 'button';
    doneBtn.addEventListener('click', () => closeModal());

    openModal({
      title: `Retest Comparison · ${detail.id}`,
      subtitle: `${detail.findingId} · ${detail.findingTitle || ''}`,
      bodyNodes,
      footerNodes: [doneBtn],
      size: 'wide',
    });
  } catch (err) {
    showToast(err?.message || 'Unable to load retest details', 'error');
  }
}

export function renderRetestingView(
  container,
  retestDashboard,
  retests,
  { findings, evidenceItems, reference, onRefresh }
) {
  clear(container);

  const totals = retestDashboard?.totals || {};
  const recentActivity = retestDashboard?.recentActivity || [];

  const headerPanel = el('section', 'glass-plane');
  const topRow = el('div', 'section-heading-row');
  const titleWrap = el('div');
  titleWrap.append(
    el('h1', 'section-title', 'Vulnerability Retesting Center'),
    el(
      'p',
      'section-desc',
      'Verify remediations with side-by-side before/after evidence, request/response comparisons, and controlled status lifecycle transitions.'
    )
  );
  const createBtn = el('button', 'btn btn-luminous btn-sm', '+ New Retest');
  createBtn.type = 'button';
  createBtn.addEventListener('click', () =>
    openCreateRetestModal({ findings, evidenceItems, reference, onSaved: onRefresh })
  );
  topRow.append(titleWrap, createBtn);

  const chain = el('div', 'lifecycle-chain mt-md');
  for (const [idx, step] of ['Open', 'In Remediation', 'Retest Pending', 'Verified Fixed'].entries()) {
    if (idx > 0) chain.append(el('span', 'lifecycle-arrow', '→'));
    chain.append(el('span', '', step));
  }
  chain.append(el('span', 'cell-sub', ' · Plus Accepted Risk & False Positive with immutable audit history'));
  headerPanel.append(topRow, chain);

  // Retesting Dashboard Stat Ribbon (100% SQLite data)
  const ribbon = el('section', 'glass-plane stat-ribbon stat-ribbon-5');
  for (const [val, label, sub] of [
    [String(totals.totalRetests ?? 0), 'Total Retests', 'All logged verification runs'],
    [String(totals.successfullyRemediated ?? 0), 'Successfully Remediated', 'Backed by after-test evidence'],
    [String(totals.stillPresent ?? 0), 'Still Present', 'Issue reproduced on retest'],
    [String(totals.partiallyRemediated ?? 0), 'Partially Remediated', 'Further hardening needed'],
    [String(totals.inconclusive ?? 0), 'Inconclusive', 'Needs additional verification'],
  ]) {
    const cell = el('div', 'stat-cell');
    cell.append(el('span', 'stat-value', val), el('span', 'stat-label', label), el('span', 'stat-sub', sub));
    ribbon.append(cell);
  }

  // Filterable Retests Table
  const tablePanel = el('section', 'glass-plane');
  const tHeadRow = el('div', 'section-heading-row');
  tHeadRow.append(el('h2', 'section-title', 'Retest Records'));

  const toolbar = el('div', 'toolbar-row');
  const searchInput = el('input', 'field-input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Search by retest ID, finding, or verification notes...';
  searchInput.setAttribute('aria-label', 'Search retests');

  const resultFilter = el('select', 'field-select');
  resultFilter.setAttribute('aria-label', 'Filter by retest result');
  resultFilter.append(Object.assign(el('option', '', 'All outcomes'), { value: '' }));
  for (const r of reference?.retestResults || []) {
    resultFilter.append(Object.assign(el('option', '', r), { value: r }));
  }
  toolbar.append(searchInput, resultFilter);
  tablePanel.append(tHeadRow, toolbar);

  const tableWrap = el('div', 'table-wrap');
  const table = el('table');
  const thead = el('thead');
  const htr = el('tr');
  htr.append(
    el('th', '', 'Retest'),
    el('th', '', 'Finding'),
    el('th', '', 'Result'),
    el('th', '', 'Evidence'),
    el('th', '', 'Date'),
    el('th', '', 'Actions')
  );
  thead.append(htr);
  const tbody = el('tbody');
  table.append(thead, tbody);
  tableWrap.append(table);
  tablePanel.append(tableWrap);

  const draw = () => {
    const q = searchInput.value.trim().toLowerCase();
    const resFilter = resultFilter.value;

    const filtered = retests.filter((r) => {
      if (resFilter && r.retestResult !== resFilter) return false;
      if (!q) return true;
      return [r.id, r.findingId, r.findingTitle, r.testerNotes, r.verificationDetails, r.remediationPerformed]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });

    clear(tbody);
    if (filtered.length === 0) {
      const tr = el('tr');
      const td = el(
        'td',
        'empty-state',
        retests.length === 0
          ? 'No retest records yet. The original OWASP Juice Shop lab was not patched or retested — create a retest record when verifying a real fix.'
          : 'No retests match your current filters.'
      );
      td.colSpan = 6;
      tr.append(td);
      tbody.append(tr);
      return;
    }

    for (const r of filtered) {
      const tr = el('tr');

      const idTd = el('td');
      const openBtn = el('button', 'table-title-btn field-mono', r.id);
      openBtn.type = 'button';
      openBtn.addEventListener('click', () => openRetestDetailModal(r.id, { reference, onRefresh }));
      idTd.append(openBtn, el('span', 'cell-sub', `Original: ${r.originalStatus}`));

      const fTd = el('td');
      fTd.append(
        el('span', '', r.findingTitle || r.findingId),
        el('span', 'cell-sub field-mono', `${r.findingId} · Now: ${r.currentFindingStatus || r.originalStatus}`)
      );

      const resTd = el('td');
      resTd.append(el('span', `state-text ${resultClass(r.retestResult)}`, r.retestResult));

      const evTd = el('td', 'field-mono', `B: ${r.beforeEvidenceId || '—'} / A: ${r.afterEvidenceId || '—'}`);
      const dateTd = el('td', '', formatShortDate(r.retestDate));

      const actTd = el('td');
      const cmpBtn = el('button', 'btn btn-glass btn-xs', 'Compare');
      cmpBtn.type = 'button';
      cmpBtn.addEventListener('click', () => openRetestDetailModal(r.id, { reference, onRefresh }));
      actTd.append(cmpBtn);

      tr.append(idTd, fTd, resTd, evTd, dateTd, actTd);
      tbody.append(tr);
    }
  };

  searchInput.addEventListener('input', draw);
  resultFilter.addEventListener('change', draw);
  draw();

  // Recent Verification Activity Timeline
  const actPanel = el('section', 'glass-plane');
  actPanel.append(
    el('h2', 'section-title', 'Recent Verification & Evidence Activity'),
    el('p', 'section-desc', 'Live audit timeline covering uploads, metadata edits, retests, and status transitions.')
  );
  if (recentActivity.length === 0) {
    actPanel.append(el('p', 'empty-state', 'No verification activity recorded yet.'));
  } else {
    const list = el('ul', 'activity-list');
    for (const a of recentActivity) {
      const li = el('li', 'activity-item');
      const dot = el('span', `activity-dot${a.entityType === 'finding' ? ' dot-finding' : ''}`);
      const body = el('div');
      body.append(
        el('p', 'activity-summary', a.summary),
        el('p', 'activity-meta', `${a.entityId} · ${a.action} · ${formatTimestamp(a.createdAt)}`)
      );
      li.append(dot, body);
      list.append(li);
    }
    actPanel.append(list);
  }

  container.append(headerPanel, ribbon, tablePanel, actPanel);
}
