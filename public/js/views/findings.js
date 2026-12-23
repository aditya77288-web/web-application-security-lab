import {
  calculateCvss,
  createFinding,
  deleteFinding,
  fetchFinding,
  fetchFindingHistory,
  transitionFindingStatus,
  updateFinding,
} from '../api.js';
import { clear, el } from '../dom.js';
import {
  confirmationStateClass,
  findingStatusClass,
  formatShortDate,
  lookupCweLabel,
  lookupOwaspLabel,
  severityClass,
} from '../format.js';
import { closeModal, openConfirmModal, openModal } from '../modal.js';
import { showToast } from '../toast.js';

function makeField(labelText, control, { full = false, hint = '' } = {}) {
  const wrap = el('div', `form-field${full ? ' span-full' : ''}`);
  const label = el('label', 'form-label', labelText);
  if (control.id) label.htmlFor = control.id;
  wrap.append(label, control);
  if (hint) wrap.append(el('p', 'field-hint', hint));
  return wrap;
}

function makeInput(id, { type = 'text', value = '', placeholder = '', required = false } = {}) {
  const input = el('input', 'field-input is-full');
  input.id = id;
  input.type = type;
  input.value = value ?? '';
  if (placeholder) input.placeholder = placeholder;
  if (required) input.required = true;
  return input;
}

function makeTextarea(id, value = '', placeholder = '') {
  const ta = el('textarea', 'field-textarea');
  ta.id = id;
  ta.value = value ?? '';
  if (placeholder) ta.placeholder = placeholder;
  return ta;
}

function makeSelect(id, options, selectedValue) {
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

export function openFindingFormModal({
  finding = null,
  assessments = [],
  reference,
  prefill = {},
  onSaved,
}) {
  const isEdit = Boolean(finding);
  if (assessments.length === 0) {
    showToast('Create an assessment first before recording a finding.', 'error');
    return;
  }

  const form = el('form', 'form-grid');
  form.noValidate = true;

  const assessmentSelect = makeSelect(
    'fnd-assessment',
    assessments.map((a) => ({ value: a.id, label: `${a.id} — ${a.name}` })),
    finding?.assessmentId || prefill.assessmentId || assessments[0].id
  );

  const titleInput = makeInput('fnd-title', {
    value: finding?.title || prefill.title || '',
    placeholder: 'e.g., Missing Authorization on Admin Invoice Export',
    required: true,
  });

  const categorySelect = makeSelect(
    'fnd-category',
    reference?.categories || ['Other'],
    finding?.category || prefill.category || 'Information Disclosure'
  );

  const owaspSelect = makeSelect(
    'fnd-owasp',
    (reference?.owaspTop10 || []).map((o) => ({ value: o.code, label: o.label })),
    finding?.owaspClassification || 'UNCLASSIFIED'
  );

  const cweSelect = makeSelect(
    'fnd-cwe',
    (reference?.cweReferences || []).map((c) => ({ value: c.id, label: c.label })),
    finding?.cweReference || 'UNCLASSIFIED'
  );

  const severitySelect = makeSelect(
    'fnd-severity',
    reference?.severities || ['Critical', 'High', 'Medium', 'Low', 'Informational'],
    finding?.severity || prefill.severity || 'Medium'
  );

  const confidenceSelect = makeSelect(
    'fnd-confidence',
    reference?.confidenceLevels || ['High', 'Medium', 'Low', 'Provisional'],
    finding?.confidence || 'Provisional'
  );

  const confirmationSelect = makeSelect(
    'fnd-confirmation',
    reference?.confirmationStates || ['Confirmed', 'Provisional', 'Suspected', 'Not Demonstrated'],
    finding?.confirmationState || 'Provisional'
  );

  const allowedEditStatuses = isEdit
    ? [
        finding.status,
        ...(reference?.allowedFindingTransitions?.[finding.status] || []).filter(
          (st) => st !== 'Verified Fixed'
        ),
      ]
    : (reference?.findingStatuses || ['Open']).filter((st) => st !== 'Verified Fixed');

  const statusSelect = makeSelect(
    'fnd-status',
    allowedEditStatuses,
    finding?.status || 'Open'
  );

  const discoveryDateInput = makeInput('fnd-date', {
    type: 'date',
    value: finding?.discoveryDate || new Date().toISOString().slice(0, 10),
  });

  const cvssVectorInput = makeInput('fnd-cvss-vector', {
    value: finding?.cvssVector || prefill.cvssVector || '',
    placeholder: 'Optional: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  });
  cvssVectorInput.classList.add('field-mono');

  const calcHint = el(
    'p',
    'field-hint',
    finding?.cvssScore !== null && finding?.cvssScore !== undefined
      ? `Current stored score: ${finding.cvssScore.toFixed(1)} (${finding.severity}). Server recalculates on save.`
      : prefill.score !== undefined
        ? `Calculated score: ${Number(prefill.score).toFixed(1)} (${prefill.severity}). Leave blank for provisional/unscored findings.`
        : 'Leave blank if a finding is provisional or not demonstrated. Server recalculates score whenever a vector is supplied.'
  );
  calcHint.id = 'fnd-cvss-hint';
  calcHint.setAttribute('aria-live', 'polite');
  cvssVectorInput.setAttribute('aria-describedby', calcHint.id);

  const cvssRow = el('div', 'cvss-inline-row');
  const calcBtn = el('button', 'btn btn-glass btn-sm', 'Calculate');
  calcBtn.type = 'button';
  calcBtn.addEventListener('click', async () => {
    const raw = cvssVectorInput.value.trim();
    if (!raw) {
      calcHint.textContent = 'Cleared vector — finding will be saved as unscored.';
      return;
    }
    try {
      const res = await calculateCvss(raw);
      cvssVectorInput.value = res.vector;
      severitySelect.value = res.severity;
      cvssVectorInput.removeAttribute('aria-invalid');
      calcHint.textContent = `Verified FIRST CVSS v3.1 score: ${res.baseScore.toFixed(1)} (${res.severity}).`;
    } catch (err) {
      cvssVectorInput.setAttribute('aria-invalid', 'true');
      calcHint.textContent = `Error: Invalid vector — ${err.message}`;
    }
  });
  cvssRow.append(cvssVectorInput, calcBtn);

  const endpointInput = makeInput('fnd-endpoint', {
    value: finding?.affectedEndpoint || '',
    placeholder: 'e.g., GET /api/v2/invoices/:id',
  });
  endpointInput.classList.add('field-mono');

  const descInput = makeTextarea(
    'fnd-description',
    finding?.description || '',
    'Factual technical description separating observed evidence from assumptions.'
  );
  const evidenceInput = makeTextarea(
    'fnd-evidence',
    finding?.evidenceReference || '',
    'Screenshot filename, HTTP request reference, or artifact ID.'
  );
  const reproInput = makeTextarea(
    'fnd-repro',
    finding?.reproductionSteps || '',
    'Step-by-step reproducible verification steps.'
  );
  const impactInput = makeTextarea(
    'fnd-impact',
    finding?.technicalImpact || '',
    'Potential or demonstrated confidentiality, integrity, or availability impact.'
  );
  const remediationInput = makeTextarea(
    'fnd-remediation',
    finding?.remediation || '',
    'Actionable engineering remediation steps.'
  );
  const notesInput = makeTextarea(
    'fnd-verification-notes',
    finding?.verificationNotes || '',
    'Retest outcomes, caveats, or manual review notes.'
  );

  const errorLine = el('p', 'form-feedback span-full');
  errorLine.id = 'fnd-form-error';
  errorLine.setAttribute('role', 'alert');
  errorLine.setAttribute('aria-live', 'polite');

  const cvssWrap = el('div', 'form-field span-full');
  const cvssLabel = el('label', 'form-label', 'CVSS 3.1 Vector (Optional)');
  cvssLabel.htmlFor = 'fnd-cvss-vector';
  cvssWrap.append(cvssLabel, cvssRow, calcHint);

  form.append(
    makeField('Assessment *', assessmentSelect, { full: true }),
    makeField('Vulnerability Title *', titleInput, { full: true }),
    makeField('Category *', categorySelect),
    makeField('Status', statusSelect),
    makeField('OWASP Top 10 (2021)', owaspSelect),
    makeField('CWE Reference', cweSelect),
    makeField('Severity', severitySelect),
    makeField('Confirmation State', confirmationSelect),
    makeField('Confidence', confidenceSelect),
    makeField('Discovery Date', discoveryDateInput),
    cvssWrap,
    makeField('Affected Endpoint / Component', endpointInput, { full: true }),
    makeField('Description', descInput, { full: true }),
    makeField('Evidence Reference', evidenceInput, { full: true }),
    makeField('Reproduction Steps', reproInput, { full: true }),
    makeField('Technical Impact', impactInput, { full: true }),
    makeField('Remediation Recommendation', remediationInput, { full: true }),
    makeField('Verification Notes', notesInput, { full: true }),
    errorLine
  );

  const cancelBtn = el('button', 'btn btn-glass btn-sm', 'Cancel');
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', () => closeModal());

  const saveBtn = el('button', 'btn btn-luminous btn-sm', isEdit ? 'Save Changes' : 'Create Finding');
  saveBtn.type = 'button';

  const handleSubmit = async (event) => {
    event?.preventDefault();
    errorLine.textContent = '';
    titleInput.removeAttribute('aria-invalid');
    titleInput.removeAttribute('aria-describedby');

    const vectorTrimmed = cvssVectorInput.value.trim();
    const payload = {
      assessmentId: assessmentSelect.value,
      title: titleInput.value.trim(),
      category: categorySelect.value,
      owaspClassification: owaspSelect.value,
      cweReference: cweSelect.value,
      severity: severitySelect.value,
      confidence: confidenceSelect.value,
      confirmationState: confirmationSelect.value,
      status: statusSelect.value,
      discoveryDate: discoveryDateInput.value || null,
      cvssVector: vectorTrimmed ? vectorTrimmed : null,
      affectedEndpoint: endpointInput.value.trim(),
      description: descInput.value.trim(),
      evidenceReference: evidenceInput.value.trim(),
      reproductionSteps: reproInput.value.trim(),
      technicalImpact: impactInput.value.trim(),
      remediation: remediationInput.value.trim(),
      verificationNotes: notesInput.value.trim(),
    };

    if (!payload.title) {
      errorLine.textContent = 'Error: Vulnerability title is required.';
      titleInput.setAttribute('aria-invalid', 'true');
      titleInput.setAttribute('aria-describedby', errorLine.id);
      titleInput.focus();
      return;
    }

    saveBtn.disabled = true;
    saveBtn.textContent = 'Saving...';
    try {
      const saved = isEdit
        ? await updateFinding(finding.id, payload)
        : await createFinding(payload);
      showToast(isEdit ? `Updated finding ${saved.id}` : `Recorded finding ${saved.id}`);
      closeModal();
      await onSaved?.(saved);
    } catch (err) {
      errorLine.textContent = `Error: ${err?.message || 'Unable to save finding.'}`;
      saveBtn.disabled = false;
      saveBtn.textContent = isEdit ? 'Save Changes' : 'Create Finding';
    }
  };

  form.addEventListener('submit', handleSubmit);
  saveBtn.addEventListener('click', handleSubmit);

  openModal({
    title: isEdit ? `Edit Finding · ${finding.id}` : 'Record Vulnerability Finding',
    subtitle: isEdit
      ? 'Update classification, status, CVSS vector, or remediation guidance.'
      : 'Clearly distinguish confirmed vulnerabilities from provisional or unverified test results.',
    bodyNodes: [form],
    footerNodes: [cancelBtn, saveBtn],
    size: 'wide',
  });
}

export function confirmDeleteFinding(finding, onDeleted) {
  if (finding.isOriginalSeed) {
    showToast('Original findings F-01 and T-02 are protected.', 'error');
    return;
  }

  openConfirmModal({
    title: `Delete ${finding.id}?`,
    subtitle: finding.title,
    message: 'This vulnerability record will be permanently deleted from SQLite. This action is logged in the activity feed.',
    warning: 'Original imported evidence screenshots are never affected.',
    confirmLabel: 'Delete Finding',
    destructive: true,
    onConfirm: async () => {
      await deleteFinding(finding.id);
      showToast(`Deleted finding ${finding.id}`);
      await onDeleted?.();
    },
  });
}

export async function openFindingDetailModal(
  id,
  { assessments, reference, onChanged, openEvidenceById, onOpenVaultItem, onOpenRetest, onCreateRetest, navigate }
) {
  try {
    const [f, historyPayload] = await Promise.all([
      fetchFinding(id),
      fetchFindingHistory(id).catch(() => ({ history: [], evidence: [], retests: [] })),
    ]);

    const grid = el('div', 'detail-grid');
    const cvssDisplay =
      f.cvssScore !== null && f.cvssScore !== undefined
        ? `${f.cvssScore.toFixed(1)} (${f.cvssVersion || '3.1'}) · ${f.cvssVector}`
        : 'Unscored (no CVSS vector assigned)';

    for (const [label, value] of [
      ['Assessment', `${f.assessmentName || f.assessmentId} (${f.assessmentId})`],
      ['Category', f.category],
      ['Severity', f.severity],
      ['Confirmation State', f.confirmationState],
      ['Confidence', f.confidence],
      ['Status', f.status],
      ['OWASP Top 10', lookupOwaspLabel(reference, f.owaspClassification)],
      ['CWE Reference', lookupCweLabel(reference, f.cweReference)],
      ['CVSS Score & Vector', cvssDisplay],
      ['Discovery Date', formatShortDate(f.discoveryDate || f.createdAt)],
      ['Affected Endpoint', f.affectedEndpoint || '—'],
      ['Archive Protection', f.isOriginalSeed ? 'Original preserved finding' : 'Editable user finding'],
    ]) {
      const cell = el('div');
      cell.append(el('div', 'fact-label', label), el('div', 'fact-val', value));
      grid.append(cell);
    }

    const bodyNodes = [grid];
    for (const [heading, content] of [
      ['Description', f.description],
      ['Evidence Reference', f.evidenceReference],
      ['Reproduction Steps', f.reproductionSteps],
      ['Technical Impact', f.technicalImpact],
      ['Remediation Recommendation', f.remediation],
      ['Verification Notes', f.verificationNotes],
    ]) {
      if (!content) continue;
      const section = el('div', 'detail-section');
      section.append(el('h4', '', heading), el('p', 'detail-pre', content));
      bodyNodes.push(section);
    }

    // Linked Vault Evidence
    const evList = historyPayload.evidence || [];
    const evSection = el('div', 'detail-section');
    evSection.append(el('h4', '', `Linked Evidence Vault Items (${evList.length})`));
    if (evList.length === 0) {
      evSection.append(el('p', 'field-hint', 'No vault evidence items linked to this finding yet.'));
    } else {
      const ul = el('ul', 'history-list');
      for (const ev of evList) {
        const li = el('li', 'history-item');
        const btn = el('button', 'table-title-btn', `${ev.id} · ${ev.title}`);
        btn.type = 'button';
        btn.addEventListener('click', () => {
          closeModal();
          onOpenVaultItem?.(ev.id);
        });
        li.append(btn, el('span', 'history-meta', `${ev.category} · ${ev.mimeType} · SHA-256 ${ev.sha256Hash.slice(0, 14)}…`));
        ul.append(li);
      }
      evSection.append(ul);
    }
    bodyNodes.push(evSection);

    // Linked Retests
    const rtList = historyPayload.retests || [];
    const rtSection = el('div', 'detail-section');
    const rtHead = el('div', 'section-heading-row');
    rtHead.append(el('h4', '', `Retest Records (${rtList.length})`));
    const newRtBtn = el('button', 'btn btn-glass btn-xs', '+ Log Retest');
    newRtBtn.type = 'button';
    newRtBtn.addEventListener('click', () => {
      closeModal();
      onCreateRetest?.(f.id);
    });
    rtHead.append(newRtBtn);
    rtSection.append(rtHead);
    if (rtList.length === 0) {
      rtSection.append(el('p', 'field-hint', 'No retest records logged for this finding yet.'));
    } else {
      const ul = el('ul', 'history-list');
      for (const r of rtList) {
        const li = el('li', 'history-item');
        const btn = el('button', 'table-title-btn', `${r.id} · ${r.retestResult}`);
        btn.type = 'button';
        btn.addEventListener('click', () => {
          closeModal();
          onOpenRetest?.(r.id);
        });
        li.append(btn, el('span', 'history-meta', `${formatShortDate(r.retestDate)} · Original: ${r.originalStatus}`));
        ul.append(li);
      }
      rtSection.append(ul);
    }
    bodyNodes.push(rtSection);

    // Immutable Lifecycle History
    const statusHist = historyPayload.history || [];
    if (statusHist.length > 0) {
      const histSection = el('div', 'detail-section');
      histSection.append(el('h4', '', `Status Lifecycle History (${statusHist.length})`));
      const ul = el('ul', 'history-list');
      for (const h of statusHist) {
        const li = el('li', 'history-item');
        const head = el('div', 'history-head');
        head.append(
          el('span', '', h.previousStatus ? `${h.previousStatus} → ${h.newStatus}` : `Initial → ${h.newStatus}`),
          el('span', 'history-meta', String(h.createdAt).slice(0, 19).replace('T', ' ') + ' UTC')
        );
        li.append(head);
        if (h.retestId) li.append(el('span', 'history-meta', `Retest: ${h.retestId}`));
        if (h.verificationNotes) li.append(el('p', 'detail-pre', h.verificationNotes));
        ul.append(li);
      }
      histSection.append(ul);
      bodyNodes.push(histSection);
    }

    const footerNodes = [];
    if (f.id === 'F-01') {
      const evBtn = el('button', 'btn btn-glass btn-sm', 'Inspect Evidence-01');
      evBtn.type = 'button';
      evBtn.addEventListener('click', () => {
        closeModal();
        openEvidenceById?.('sql-error');
      });
      const sqlBtn = el('button', 'btn btn-glass btn-sm', 'Open SQL Lab');
      sqlBtn.type = 'button';
      sqlBtn.addEventListener('click', () => {
        closeModal();
        navigate?.('sql-lab');
      });
      footerNodes.push(evBtn, sqlBtn);
    }

    if (!f.isOriginalSeed) {
      const delBtn = el('button', 'btn btn-danger btn-sm', 'Delete');
      delBtn.type = 'button';
      delBtn.addEventListener('click', () => {
        closeModal();
        confirmDeleteFinding(f, onChanged);
      });
      footerNodes.push(delBtn);
    }

    const editBtn = el('button', 'btn btn-glass btn-sm', 'Edit Finding');
    editBtn.type = 'button';
    editBtn.addEventListener('click', () => {
      closeModal();
      openFindingFormModal({
        finding: f,
        assessments,
        reference,
        onSaved: onChanged,
      });
    });

    const closeBtn = el('button', 'btn btn-luminous btn-sm', 'Done');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', () => closeModal());
    footerNodes.push(editBtn, closeBtn);

    openModal({
      title: f.title,
      subtitle: `${f.id} · ${f.severity} · ${f.confirmationState}`,
      bodyNodes,
      footerNodes,
      size: 'wide',
    });
  } catch (err) {
    showToast(err?.message || 'Unable to load finding details', 'error');
  }
}

export function renderFindingsView(container, findings, assessments, reference, actions = {}) {
  clear(container);

  const headerPanel = el('section', 'glass-plane');
  const topRow = el('div', 'section-heading-row');
  const titleWrap = el('div');
  titleWrap.append(
    el('h1', 'section-title', 'Vulnerability Intelligence'),
    el(
      'p',
      'section-desc',
      'Track confirmed, provisional, and inconclusive findings with OWASP Top 10, CWE, and server-verified CVSS 3.1 scoring.'
    )
  );
  const createBtn = el('button', 'btn btn-luminous btn-sm', '+ New Finding');
  createBtn.type = 'button';
  createBtn.addEventListener('click', () =>
    openFindingFormModal({ assessments, reference, onSaved: actions.onRefresh })
  );
  topRow.append(titleWrap, createBtn);

  const toolbar = el('div', 'toolbar-row');
  const searchInput = el('input', 'field-input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Search by ID, title, endpoint, OWASP, or CWE...';
  searchInput.setAttribute('aria-label', 'Search findings');

  const severitySelect = el('select', 'field-select');
  severitySelect.setAttribute('aria-label', 'Filter by severity');
  severitySelect.append(Object.assign(el('option', '', 'All severities'), { value: '' }));
  for (const s of reference?.severities || []) {
    severitySelect.append(Object.assign(el('option', '', s), { value: s }));
  }

  const assessmentSelect = el('select', 'field-select');
  assessmentSelect.setAttribute('aria-label', 'Filter by assessment');
  assessmentSelect.append(Object.assign(el('option', '', 'All assessments'), { value: '' }));
  for (const a of assessments) {
    assessmentSelect.append(Object.assign(el('option', '', a.name), { value: a.id }));
  }

  const categorySelect = el('select', 'field-select');
  categorySelect.setAttribute('aria-label', 'Filter by category');
  categorySelect.append(Object.assign(el('option', '', 'All categories'), { value: '' }));
  for (const c of reference?.categories || []) {
    categorySelect.append(Object.assign(el('option', '', c), { value: c }));
  }

  const sortSelect = el('select', 'field-select');
  sortSelect.setAttribute('aria-label', 'Sort findings');
  for (const [val, label] of [
    ['severity', 'Sort: Severity'],
    ['cvss', 'Sort: CVSS Score'],
    ['newest', 'Sort: Newest'],
    ['oldest', 'Sort: Oldest'],
    ['status', 'Sort: Status'],
  ]) {
    sortSelect.append(Object.assign(el('option', '', label), { value: val }));
  }

  toolbar.append(searchInput, severitySelect, assessmentSelect, categorySelect, sortSelect);
  headerPanel.append(topRow, toolbar);

  const tablePanel = el('section', 'glass-plane');
  const tableWrap = el('div', 'table-wrap');
  const table = el('table');
  const thead = el('thead');
  const htr = el('tr');
  htr.append(
    el('th', '', 'Finding'),
    el('th', '', 'Classification'),
    el('th', '', 'Severity / CVSS'),
    el('th', '', 'State'),
    el('th', '', 'Status'),
    el('th', '', 'Actions')
  );
  thead.append(htr);
  const tbody = el('tbody');
  table.append(thead, tbody);
  tableWrap.append(table);
  tablePanel.append(tableWrap);

  const severityRank = { Critical: 1, High: 2, Medium: 3, Low: 4, Informational: 5 };

  const draw = () => {
    const q = searchInput.value.trim().toLowerCase();
    const sev = severitySelect.value;
    const asmId = assessmentSelect.value;
    const cat = categorySelect.value;
    const sortBy = sortSelect.value;

    const filtered = findings.filter((f) => {
      if (sev && f.severity !== sev) return false;
      if (asmId && f.assessmentId !== asmId) return false;
      if (cat && f.category !== cat) return false;
      if (!q) return true;
      return [
        f.id,
        f.title,
        f.description,
        f.category,
        f.affectedEndpoint,
        f.owaspClassification,
        f.cweReference,
        f.confirmationState,
        f.assessmentName,
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });

    filtered.sort((a, b) => {
      if (sortBy === 'oldest') return String(a.createdAt).localeCompare(String(b.createdAt));
      if (sortBy === 'cvss') return (b.cvssScore ?? -1) - (a.cvssScore ?? -1);
      if (sortBy === 'status') return String(a.status).localeCompare(String(b.status));
      if (sortBy === 'severity') {
        return (severityRank[a.severity] || 9) - (severityRank[b.severity] || 9) ||
          (b.cvssScore ?? -1) - (a.cvssScore ?? -1);
      }
      return String(b.createdAt).localeCompare(String(a.createdAt));
    });

    clear(tbody);
    if (filtered.length === 0) {
      const tr = el('tr');
      const td = el('td', 'empty-state', 'No findings match your current filters.');
      td.colSpan = 6;
      tr.append(td);
      tbody.append(tr);
      return;
    }

    for (const f of filtered) {
      const tr = el('tr');

      const titleTd = el('td');
      const titleBtn = el('button', 'table-title-btn', f.title);
      titleBtn.type = 'button';
      titleBtn.addEventListener('click', () =>
        openFindingDetailModal(f.id, {
          assessments,
          reference,
          onChanged: actions.onRefresh,
          openEvidenceById: actions.openEvidenceById,
          onOpenVaultItem: actions.onOpenVaultItem,
          onOpenRetest: actions.onOpenRetest,
          onCreateRetest: actions.onCreateRetest,
          navigate: actions.navigate,
        })
      );
      titleTd.append(
        titleBtn,
        el(
          'span',
          'cell-sub',
          `${f.id} · ${f.assessmentName || f.assessmentId}${f.isOriginalSeed ? ' · Preserved' : ''}`
        )
      );

      const classTd = el('td');
      classTd.append(
        el('span', '', f.category),
        el('span', 'cell-sub field-mono', `${f.owaspClassification} · ${f.cweReference}`)
      );

      const sevTd = el('td');
      sevTd.append(
        el('span', `state-text ${severityClass(f.severity)}`, f.severity),
        el(
          'span',
          'cell-sub field-mono',
          f.cvssScore !== null && f.cvssScore !== undefined ? `CVSS ${f.cvssScore.toFixed(1)}` : 'Unscored'
        )
      );

      const stateTd = el('td');
      stateTd.append(
        el('span', `state-text ${confirmationStateClass(f.confirmationState)}`, f.confirmationState),
        el('span', 'cell-sub', `${f.confidence} confidence`)
      );

      const statusTd = el('td');
      const allowedNext = (reference?.allowedFindingTransitions?.[f.status] || []).filter(
        (s) => s !== 'Verified Fixed'
      );
      const selectable = [f.status, ...allowedNext];
      const inlineStatus = el('select', `field-select status-select-compact ${findingStatusClass(f.status)}`);
      inlineStatus.setAttribute('aria-label', `Status for ${f.id}`);
      for (const s of selectable) {
        const opt = el('option', '', s);
        opt.value = s;
        if (s === f.status) opt.selected = true;
        inlineStatus.append(opt);
      }
      inlineStatus.addEventListener('change', async () => {
        const nextStatus = inlineStatus.value;
        if (nextStatus === f.status) return;
        inlineStatus.disabled = true;
        try {
          await transitionFindingStatus(f.id, {
            status: nextStatus,
            verificationNotes: `Updated inline from ${f.status} to ${nextStatus}.`,
          });
          showToast(`${f.id} transitioned to ${nextStatus}`);
          await actions.onRefresh?.();
        } catch (err) {
          inlineStatus.value = f.status;
          inlineStatus.disabled = false;
          showToast(err?.message || 'Status transition rejected', 'error');
        }
      });
      statusTd.append(inlineStatus);

      const actionsTd = el('td');
      const btns = el('div', 'inline-actions');

      const viewBtn = el('button', 'btn btn-glass btn-xs', 'View');
      viewBtn.type = 'button';
      viewBtn.addEventListener('click', () =>
        openFindingDetailModal(f.id, {
          assessments,
          reference,
          onChanged: actions.onRefresh,
          openEvidenceById: actions.openEvidenceById,
          onOpenVaultItem: actions.onOpenVaultItem,
          onOpenRetest: actions.onOpenRetest,
          onCreateRetest: actions.onCreateRetest,
          navigate: actions.navigate,
        })
      );

      const editBtn = el('button', 'btn btn-glass btn-xs', 'Edit');
      editBtn.type = 'button';
      editBtn.addEventListener('click', () =>
        openFindingFormModal({
          finding: f,
          assessments,
          reference,
          onSaved: actions.onRefresh,
        })
      );

      const delBtn = el('button', 'btn btn-danger btn-xs', 'Delete');
      delBtn.type = 'button';
      if (f.isOriginalSeed) {
        delBtn.disabled = true;
        delBtn.title = 'Original findings F-01 and T-02 are protected archive records.';
      } else {
        delBtn.addEventListener('click', () => confirmDeleteFinding(f, actions.onRefresh));
      }

      btns.append(viewBtn, editBtn, delBtn);
      actionsTd.append(btns);

      tr.append(titleTd, classTd, sevTd, stateTd, statusTd, actionsTd);
      tbody.append(tr);
    }
  };

  searchInput.addEventListener('input', draw);
  severitySelect.addEventListener('change', draw);
  assessmentSelect.addEventListener('change', draw);
  categorySelect.addEventListener('change', draw);
  sortSelect.addEventListener('change', draw);
  draw();

  container.append(headerPanel, tablePanel);
}
