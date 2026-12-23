import {
  createAssessment,
  deleteAssessment,
  fetchAssessment,
  updateAssessment,
} from '../api.js';
import { clear, el } from '../dom.js';
import {
  assessmentStatusClass,
  formatShortDate,
  formatTimestamp,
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
  for (const val of options) {
    const opt = el('option', '', val);
    opt.value = val;
    if (val === selectedValue) opt.selected = true;
    sel.append(opt);
  }
  return sel;
}

export function openAssessmentFormModal({
  assessment = null,
  reference,
  onSaved,
}) {
  const isEdit = Boolean(assessment);
  const statuses = reference?.assessmentStatuses || [
    'Draft',
    'Planned',
    'In Progress',
    'Completed',
    'Archived',
  ];

  const form = el('form', 'form-grid');
  form.noValidate = true;

  const nameInput = makeInput('asm-name', {
    value: assessment?.name || '',
    placeholder: 'e.g., Internal Staging API Security Review',
    required: true,
  });
  const targetNameInput = makeInput('asm-target-name', {
    value: assessment?.targetName || '',
    placeholder: 'e.g., Staging Billing API',
    required: true,
  });
  const targetUrlInput = makeInput('asm-target-url', {
    type: 'url',
    value: assessment?.targetUrl || '',
    placeholder: 'https://staging.example.internal',
    required: true,
  });
  const statusSelect = makeSelect('asm-status', statuses, assessment?.status || 'Draft');
  const startDateInput = makeInput('asm-start-date', {
    type: 'date',
    value: assessment?.startDate || '',
  });
  const completionDateInput = makeInput('asm-completion-date', {
    type: 'date',
    value: assessment?.completionDate || '',
  });
  const descInput = makeTextarea(
    'asm-description',
    assessment?.description || '',
    'Summary of assessment objectives and context.'
  );
  const scopeInput = makeTextarea(
    'asm-scope',
    assessment?.scope || '',
    'Endpoints, applications, or hosts explicitly in scope.'
  );
  const outScopeInput = makeTextarea(
    'asm-out-of-scope',
    assessment?.outOfScope || '',
    'Assets, environments, or test types excluded from testing.'
  );
  const notesInput = makeTextarea(
    'asm-notes',
    assessment?.testerNotes || '',
    'Tester notes, environment details, or coordination contacts.'
  );
  const limitsInput = makeTextarea(
    'asm-limitations',
    assessment?.limitations || '',
    'Time constraints, access limits, or unverified test areas.'
  );

  const authWrap = el('label', 'auth-check-box span-full');
  const authCheck = el('input');
  authCheck.type = 'checkbox';
  authCheck.id = 'asm-auth-confirmed';
  authCheck.checked = Boolean(assessment?.authorizationConfirmed);
  const authText = el(
    'span',
    '',
    'I confirm I own this target or hold explicit written authorization to register and assess it.'
  );
  authWrap.append(authCheck, authText);

  const errorLine = el('p', 'form-feedback span-full');
  errorLine.id = 'asm-form-error';
  errorLine.setAttribute('role', 'alert');
  errorLine.setAttribute('aria-live', 'polite');

  form.append(
    makeField('Assessment Name *', nameInput, { full: true }),
    makeField('Target Name *', targetNameInput),
    makeField('Status', statusSelect),
    makeField('Target URL (http/https only) *', targetUrlInput, { full: true }),
    makeField('Start Date', startDateInput),
    makeField('Completion Date', completionDateInput),
    makeField('Description', descInput, { full: true }),
    makeField('Testing Scope', scopeInput, { full: true }),
    makeField('Out-of-Scope Assets', outScopeInput, { full: true }),
    makeField('Tester Notes', notesInput, { full: true }),
    makeField('Assessment Limitations', limitsInput, { full: true }),
    authWrap,
    errorLine
  );

  const cancelBtn = el('button', 'btn btn-glass btn-sm', 'Cancel');
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', () => closeModal());

  const saveBtn = el('button', 'btn btn-luminous btn-sm', isEdit ? 'Save Changes' : 'Create Assessment');
  saveBtn.type = 'button';

  const clearInvalid = () => {
    for (const ctrl of [nameInput, targetNameInput, targetUrlInput, authCheck]) {
      ctrl.removeAttribute('aria-invalid');
      ctrl.removeAttribute('aria-describedby');
    }
  };

  const handleSubmit = async (event) => {
    event?.preventDefault();
    errorLine.textContent = '';
    clearInvalid();

    const payload = {
      name: nameInput.value.trim(),
      targetName: targetNameInput.value.trim(),
      targetUrl: targetUrlInput.value.trim(),
      status: statusSelect.value,
      startDate: startDateInput.value || null,
      completionDate: completionDateInput.value || null,
      description: descInput.value.trim(),
      scope: scopeInput.value.trim(),
      outOfScope: outScopeInput.value.trim(),
      testerNotes: notesInput.value.trim(),
      limitations: limitsInput.value.trim(),
      authorizationConfirmed: authCheck.checked,
    };

    if (!payload.name || !payload.targetName || !payload.targetUrl) {
      errorLine.textContent = 'Error: Assessment name, target name, and target URL are required.';
      const missing = [
        [!payload.name, nameInput],
        [!payload.targetName, targetNameInput],
        [!payload.targetUrl, targetUrlInput],
      ].filter(([cond]) => cond).map(([, ctrl]) => ctrl);
      for (const ctrl of missing) {
        ctrl.setAttribute('aria-invalid', 'true');
        ctrl.setAttribute('aria-describedby', errorLine.id);
      }
      missing[0]?.focus();
      return;
    }
    if (!payload.authorizationConfirmed && (!isEdit || ['Planned', 'In Progress'].includes(payload.status))) {
      errorLine.textContent =
        'Error: Explicit authorization confirmation is required for planned or active assessments.';
      authCheck.setAttribute('aria-invalid', 'true');
      authCheck.setAttribute('aria-describedby', errorLine.id);
      authCheck.focus();
      return;
    }

    saveBtn.disabled = true;
    saveBtn.textContent = 'Saving...';
    try {
      const saved = isEdit
        ? await updateAssessment(assessment.id, payload)
        : await createAssessment(payload);
      showToast(isEdit ? 'Assessment updated' : 'Assessment created');
      closeModal();
      await onSaved?.(saved);
    } catch (err) {
      errorLine.textContent = `Error: ${err?.message || 'Unable to save assessment.'}`;
      saveBtn.disabled = false;
      saveBtn.textContent = isEdit ? 'Save Changes' : 'Create Assessment';
    }
  };

  form.addEventListener('submit', handleSubmit);
  saveBtn.addEventListener('click', handleSubmit);

  openModal({
    title: isEdit ? `Edit Assessment · ${assessment.id}` : 'Create Assessment',
    subtitle: isEdit
      ? 'Update scope, dates, status, or tester notes.'
      : 'Register an authorized target before documenting security findings.',
    bodyNodes: [form],
    footerNodes: [cancelBtn, saveBtn],
    size: 'wide',
  });
}

export function confirmDeleteAssessment(assessment, onDeleted) {
  if (assessment.isOriginalSeed) {
    showToast('Original OWASP Juice Shop assessment is protected.', 'error');
    return;
  }

  const hasFindings = (assessment.findingCount || 0) > 0;
  openConfirmModal({
    title: `Delete ${assessment.id}?`,
    subtitle: assessment.name,
    message: hasFindings
      ? `This assessment has ${assessment.findingCount} linked finding(s). Deleting it will permanently remove those linked findings from SQLite.`
      : 'This assessment has no linked findings and will be permanently removed from SQLite.',
    warning: 'Original imported evidence screenshots and the archived DOCX report remain untouched.',
    confirmLabel: hasFindings ? 'Delete Assessment & Linked Findings' : 'Delete Assessment',
    destructive: true,
    onConfirm: async () => {
      await deleteAssessment(assessment.id, { cascade: hasFindings });
      showToast(`Deleted assessment ${assessment.id}`);
      await onDeleted?.();
    },
  });
}

export async function openAssessmentDetailModal(id, { reference, onChanged, onAddFinding, onOpenFinding }) {
  try {
    const detail = await fetchAssessment(id);

    const grid = el('div', 'detail-grid');
    for (const [label, value] of [
      ['Target Name', detail.targetName],
      ['Target URL', detail.targetUrl],
      ['Status', detail.status],
      ['Authorization Confirmed', detail.authorizationConfirmed ? 'Yes — Explicit confirmation' : 'No'],
      ['Start Date', formatShortDate(detail.startDate)],
      ['Completion Date', formatShortDate(detail.completionDate)],
      ['Record Type', detail.isOriginalSeed ? 'Original Archived Lab' : 'User-Created Assessment'],
      ['Linked Findings', String((detail.findings || []).length)],
    ]) {
      const cell = el('div');
      cell.append(el('div', 'fact-label', label), el('div', 'fact-val', value));
      grid.append(cell);
    }

    const bodyNodes = [grid];

    for (const [heading, text] of [
      ['Description', detail.description],
      ['Testing Scope', detail.scope],
      ['Out-of-Scope Assets', detail.outOfScope],
      ['Tester Notes', detail.testerNotes],
      ['Assessment Limitations', detail.limitations],
    ]) {
      if (!text) continue;
      const section = el('div', 'detail-section');
      section.append(el('h4', '', heading), el('p', 'detail-pre', text));
      bodyNodes.push(section);
    }

    // Linked findings list
    const findingsSection = el('div', 'detail-section');
    const findingsHead = el('div', 'section-heading-row');
    findingsHead.append(el('h4', '', `Linked Findings (${(detail.findings || []).length})`));
    const addFindingBtn = el('button', 'btn btn-glass btn-xs', '+ Add Finding');
    addFindingBtn.type = 'button';
    addFindingBtn.addEventListener('click', () => {
      closeModal();
      onAddFinding?.(detail.id);
    });
    findingsHead.append(addFindingBtn);
    findingsSection.append(findingsHead);

    if (!detail.findings || detail.findings.length === 0) {
      findingsSection.append(el('p', 'field-hint', 'No findings linked to this assessment yet.'));
    } else {
      const tableWrap = el('div', 'table-wrap');
      const table = el('table');
      const tbody = el('tbody');
      for (const f of detail.findings) {
        const tr = el('tr');
        const tdTitle = el('td');
        const btn = el('button', 'table-title-btn', `${f.id} · ${f.title}`);
        btn.type = 'button';
        btn.addEventListener('click', () => {
          closeModal();
          onOpenFinding?.(f.id);
        });
        tdTitle.append(btn);
        const tdSev = el('td');
        tdSev.append(el('span', `state-text ${severityClass(f.severity)}`, f.severity));
        const tdStatus = el('td', '', f.status);
        tr.append(tdTitle, tdSev, tdStatus);
        tbody.append(tr);
      }
      table.append(tbody);
      tableWrap.append(table);
      findingsSection.append(tableWrap);
    }
    bodyNodes.push(findingsSection);

    // History timeline
    const historySection = el('div', 'detail-section');
    historySection.append(el('h4', '', `Assessment History (${(detail.history || []).length})`));
    if (!detail.history || detail.history.length === 0) {
      historySection.append(el('p', 'field-hint', 'No history entries logged yet.'));
    } else {
      const list = el('ul', 'activity-list');
      for (const item of detail.history) {
        const li = el('li', 'activity-item');
        const content = el('div');
        content.append(
          el('p', 'activity-summary', item.summary),
          el('p', 'activity-meta', `${item.entityId} · ${item.action} · ${formatTimestamp(item.createdAt)}`)
        );
        li.append(el('span', `activity-dot${item.entityType === 'finding' ? ' dot-finding' : ''}`), content);
        list.append(li);
      }
      historySection.append(list);
    }
    bodyNodes.push(historySection);

    const footerNodes = [];
    if (!detail.isOriginalSeed) {
      const delBtn = el('button', 'btn btn-danger btn-sm', 'Delete');
      delBtn.type = 'button';
      delBtn.addEventListener('click', () => {
        closeModal();
        confirmDeleteAssessment(detail, onChanged);
      });
      footerNodes.push(delBtn);
    }

    const editBtn = el('button', 'btn btn-glass btn-sm', 'Edit Assessment');
    editBtn.type = 'button';
    editBtn.addEventListener('click', () => {
      closeModal();
      openAssessmentFormModal({ assessment: detail, reference, onSaved: onChanged });
    });

    const closeBtn = el('button', 'btn btn-luminous btn-sm', 'Done');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', () => closeModal());

    footerNodes.push(editBtn, closeBtn);

    openModal({
      title: detail.name,
      subtitle: `${detail.id} · ${detail.targetUrl}`,
      bodyNodes,
      footerNodes,
      size: 'wide',
    });
  } catch (err) {
    showToast(err?.message || 'Unable to load assessment details', 'error');
  }
}

export function renderAssessmentsView(container, assessments, reference, actions = {}) {
  clear(container);

  const headerPanel = el('section', 'glass-plane');
  const topRow = el('div', 'section-heading-row');
  const titleWrap = el('div');
  titleWrap.append(
    el('h1', 'section-title', 'Assessment Management'),
    el(
      'p',
      'section-desc',
      'Create, scope, track, and audit authorized security assessments stored persistently in SQLite.'
    )
  );
  const createBtn = el('button', 'btn btn-luminous btn-sm', '+ New Assessment');
  createBtn.type = 'button';
  createBtn.addEventListener('click', () =>
    openAssessmentFormModal({ reference, onSaved: actions.onRefresh })
  );
  topRow.append(titleWrap, createBtn);

  const toolbar = el('div', 'toolbar-row');
  const searchInput = el('input', 'field-input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Search by ID, name, target, or URL...';
  searchInput.setAttribute('aria-label', 'Search assessments');

  const statusFilter = el('select', 'field-select');
  statusFilter.setAttribute('aria-label', 'Filter by assessment status');
  const allOpt = el('option', '', 'All statuses');
  allOpt.value = '';
  statusFilter.append(allOpt);
  for (const s of reference?.assessmentStatuses || []) {
    const opt = el('option', '', s);
    opt.value = s;
    statusFilter.append(opt);
  }

  const sortSelect = el('select', 'field-select');
  sortSelect.setAttribute('aria-label', 'Sort assessments');
  for (const [val, label] of [
    ['newest', 'Sort: Newest'],
    ['oldest', 'Sort: Oldest'],
    ['status', 'Sort: Status'],
    ['name', 'Sort: Name'],
  ]) {
    const opt = el('option', '', label);
    opt.value = val;
    sortSelect.append(opt);
  }

  toolbar.append(searchInput, statusFilter, sortSelect);
  headerPanel.append(topRow, toolbar);

  const tablePanel = el('section', 'glass-plane');
  const tableWrap = el('div', 'table-wrap');
  const table = el('table');
  const thead = el('thead');
  const htr = el('tr');
  htr.append(
    el('th', '', 'Assessment'),
    el('th', '', 'Target URL'),
    el('th', '', 'Status'),
    el('th', '', 'Findings'),
    el('th', '', 'Created'),
    el('th', '', 'Actions')
  );
  thead.append(htr);
  const tbody = el('tbody');
  table.append(thead, tbody);
  tableWrap.append(table);
  tablePanel.append(tableWrap);

  const draw = () => {
    const q = searchInput.value.trim().toLowerCase();
    const st = statusFilter.value;
    const sortBy = sortSelect.value;

    const filtered = assessments.filter((a) => {
      if (st && a.status !== st) return false;
      if (!q) return true;
      return [a.id, a.name, a.targetName, a.targetUrl, a.description]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });

    filtered.sort((a, b) => {
      if (sortBy === 'oldest') return String(a.createdAt).localeCompare(String(b.createdAt));
      if (sortBy === 'status') {
        return String(a.status).localeCompare(String(b.status)) ||
          String(b.createdAt).localeCompare(String(a.createdAt));
      }
      if (sortBy === 'name') return String(a.name).localeCompare(String(b.name));
      return String(b.createdAt).localeCompare(String(a.createdAt));
    });

    clear(tbody);
    if (filtered.length === 0) {
      const tr = el('tr');
      const td = el('td', 'empty-state', 'No assessments match your current search or filter.');
      td.colSpan = 6;
      tr.append(td);
      tbody.append(tr);
      return;
    }

    for (const a of filtered) {
      const tr = el('tr');

      const nameTd = el('td');
      const titleBtn = el('button', 'table-title-btn', a.name);
      titleBtn.type = 'button';
      titleBtn.addEventListener('click', () =>
        openAssessmentDetailModal(a.id, {
          reference,
          onChanged: actions.onRefresh,
          onAddFinding: actions.onAddFindingForAssessment,
          onOpenFinding: actions.onOpenFinding,
        })
      );
      nameTd.append(
        titleBtn,
        el('span', 'cell-sub', `${a.id} · ${a.targetName}${a.isOriginalSeed ? ' · Protected Seed' : ''}`)
      );

      const urlTd = el('td');
      urlTd.append(el('span', 'field-mono', a.targetUrl));

      const statusTd = el('td');
      statusTd.append(el('span', `state-text ${assessmentStatusClass(a.status)}`, a.status));

      const countTd = el('td', 'field-mono', String(a.findingCount ?? 0));
      const dateTd = el('td', '', formatShortDate(a.startDate || a.createdAt));

      const actionsTd = el('td');
      const btnGroup = el('div', 'inline-actions');

      const viewBtn = el('button', 'btn btn-glass btn-xs', 'View');
      viewBtn.type = 'button';
      viewBtn.addEventListener('click', () =>
        openAssessmentDetailModal(a.id, {
          reference,
          onChanged: actions.onRefresh,
          onAddFinding: actions.onAddFindingForAssessment,
          onOpenFinding: actions.onOpenFinding,
        })
      );

      const editBtn = el('button', 'btn btn-glass btn-xs', 'Edit');
      editBtn.type = 'button';
      editBtn.addEventListener('click', () =>
        openAssessmentFormModal({ assessment: a, reference, onSaved: actions.onRefresh })
      );

      const delBtn = el('button', 'btn btn-danger btn-xs', 'Delete');
      delBtn.type = 'button';
      if (a.isOriginalSeed) {
        delBtn.disabled = true;
        delBtn.title = 'Original OWASP Juice Shop assessment is protected from deletion.';
      } else {
        delBtn.addEventListener('click', () => confirmDeleteAssessment(a, actions.onRefresh));
      }

      btnGroup.append(viewBtn, editBtn, delBtn);
      actionsTd.append(btnGroup);

      tr.append(nameTd, urlTd, statusTd, countTd, dateTd, actionsTd);
      tbody.append(tr);
    }
  };

  searchInput.addEventListener('input', draw);
  statusFilter.addEventListener('change', draw);
  sortSelect.addEventListener('change', draw);
  draw();

  container.append(headerPanel, tablePanel);
}
