import {
  deleteReportRecord,
  generateReport,
  verifyReportIntegrity,
} from '../api.js';
import { clear, el, formatBytes } from '../dom.js';
import { formatTimestamp } from '../format.js';
import { closeModal, openConfirmModal, openModal } from '../modal.js';
import { copyText, showToast } from '../toast.js';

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

function makeCheckOption(id, title, desc, checked = true) {
  const label = el('label', 'report-check-option');
  const input = el('input');
  input.type = 'checkbox';
  input.id = id;
  input.checked = checked;
  const copy = el('div', 'report-check-copy');
  copy.append(el('strong', '', title), el('span', 'field-hint', desc));
  label.append(input, copy);
  return { label, input };
}

function buildSeveritySummaryText(summary) {
  if (!summary || !summary.findings) return '0 findings';
  const parts = [];
  if (summary.critical) parts.push(`${summary.critical} Crit`);
  if (summary.high) parts.push(`${summary.high} High`);
  if (summary.medium) parts.push(`${summary.medium} Med`);
  if (summary.low) parts.push(`${summary.low} Low`);
  if (summary.informational) parts.push(`${summary.informational} Info`);
  return `${summary.findings} total (${parts.join(' · ')})`;
}

export function openReportPreviewModal({ title, subtitle, previewUrl = null, htmlContent = null, report = null, onDeleted = null }) {
  const body = el('div', 'report-preview-body');

  if (report) {
    const metaStrip = el('div', 'report-preview-meta');
    metaStrip.append(
      el('span', 'mono-tag', `${report.id} · ${report.versionLabel}`),
      el('span', 'mono-tag', `${report.format.toUpperCase()} · ${formatBytes(report.fileSize)}`),
      el('span', 'mono-tag', `${report.assessmentRef}`),
      el('span', 'mono-tag', buildSeveritySummaryText(report.summary))
    );
    body.append(metaStrip);

    const hashBox = el('div', 'report-hash-strip');
    const hashCode = el('code', 'hash-code', `SHA-256: ${report.sha256Hash}`);
    const copyBtn = el('button', 'btn btn-glass btn-xs', 'Copy Hash');
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', () => copyText(report.sha256Hash, 'Report SHA-256 copied'));
    hashBox.append(hashCode, copyBtn);
    body.append(hashBox);

    const verifyOut = el('div', 'field-hint');
    verifyOut.setAttribute('aria-live', 'polite');
    verifyOut.hidden = true;
    body.append(verifyOut);

    const verifyBtn = el('button', 'btn btn-glass btn-xs', 'Verify Integrity');
    verifyBtn.type = 'button';
    verifyBtn.addEventListener('click', async () => {
      verifyBtn.disabled = true;
      verifyOut.hidden = false;
      verifyOut.className = 'field-hint';
      verifyOut.textContent = 'Checking SHA-256 checksum on disk...';
      try {
        const res = await verifyReportIntegrity(report.id);
        if (res.verified) {
          verifyOut.className = 'integrity-ok';
          verifyOut.textContent = `Verified — on-disk SHA-256 and size (${formatBytes(res.computedSizeBytes)}) match database metadata.`;
        } else {
          verifyOut.className = 'integrity-bad';
          verifyOut.textContent = `Mismatch detected — stored ${res.storedSha256.slice(0, 12)}... vs computed ${res.computedSha256.slice(0, 12)}...`;
        }
      } catch (err) {
        verifyOut.className = 'integrity-bad';
        verifyOut.textContent = err.message || 'Verification failed.';
      } finally {
        verifyBtn.disabled = false;
      }
    });
    hashBox.append(verifyBtn);

    const isLivePdfReRender =
      report.format === 'pdf' && Boolean(previewUrl && previewUrl.includes('mode=html'));
    if (isLivePdfReRender) {
      const warnBox = el('div', 'notice-strip report-live-warning');
      warnBox.setAttribute('role', 'alert');
      warnBox.append(
        el('strong', '', 'Live Re-Render — Not an Immutable Historical Snapshot'),
        el(
          'p',
          '',
          'This HTML preview is rebuilt live from the current SQLite database records and may differ from the originally generated, SHA-256-verified archived PDF stored on disk. Use Download PDF or Verify Integrity for the original archived file.'
        )
      );
      body.append(warnBox);
    }
  } else {
    body.append(
      el(
        'p',
        'field-hint',
        'Live unsaved HTML preview rendered directly from the current SQLite records in a sandboxed frame (scripts disabled). This is not an immutable historical snapshot.'
      )
    );
  }

  // Empty sandbox attribute strictly blocks scripts, forms, popups, and same-origin access.
  // Loading via src uses the preview route's dedicated HTML_PREVIEW_CSP header so report styles apply safely.
  const frameWrap = el('div', 'report-frame-wrap');
  const iframe = el('iframe', 'report-preview-frame');
  iframe.setAttribute('sandbox', '');
  iframe.title = title || 'Security assessment report preview';
  if (previewUrl) {
    iframe.src = previewUrl;
  } else if (htmlContent) {
    iframe.srcdoc = htmlContent;
  }
  frameWrap.append(iframe);
  body.append(frameWrap);

  const footerNodes = [];
  if (report) {
    const dlLink = el('a', 'btn btn-luminous btn-sm', `Download ${report.format.toUpperCase()}`);
    dlLink.href = report.downloadUrl;
    footerNodes.push(dlLink);

    if (onDeleted) {
      const delBtn = el('button', 'btn btn-danger btn-sm', 'Delete');
      delBtn.type = 'button';
      delBtn.addEventListener('click', () => {
        openConfirmModal({
          title: `Delete Report ${report.id}?`,
          message: `Remove generated ${report.format.toUpperCase()} report "${report.title}" (${report.versionLabel}) from history and disk? Source assessments, findings, evidence, retests, and the original .docx report remain untouched.`,
          confirmLabel: 'Delete Report',
          destructive: true,
          onConfirm: async () => {
            await deleteReportRecord(report.id);
            showToast(`Deleted report ${report.id}`);
            await onDeleted();
          },
        });
      });
      footerNodes.push(delBtn);
    }
  }

  const closeBtn = el('button', 'btn btn-glass btn-sm', 'Close');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', closeModal);
  footerNodes.push(closeBtn);

  openModal({
    title,
    subtitle,
    bodyNodes: [body],
    footerNodes,
    size: 'wide',
  });
}

export function openGenerateReportModal({ assessments, reference, onGenerated }) {
  const form = el('form', 'form-grid');
  form.noValidate = true;

  if (!assessments.length) {
    openModal({
      title: 'Generate Assessment Report',
      subtitle: 'No assessments available',
      bodyNodes: [el('p', 'modal-copy', 'Create an assessment first before generating a report.')],
      size: 'compact',
    });
    return;
  }

  const asmSelect = makeSelect(
    'rpt-assessment',
    assessments.map((a) => ({ value: a.id, label: `${a.id} — ${a.name}` })),
    assessments[0].id
  );

  const formatSelect = makeSelect(
    'rpt-format',
    [
      { value: 'pdf', label: 'PDF Report (.pdf) — Headers, Footers & Page Numbers' },
      { value: 'html', label: 'Print-Friendly HTML (.html) — Sandboxed & Escaped' },
    ],
    'pdf'
  );

  const titleInput = el('input', 'field-input is-full');
  titleInput.id = 'rpt-title';
  titleInput.type = 'text';
  titleInput.maxLength = 160;
  titleInput.placeholder = 'Optional (defaults to "<Assessment Name> — Security Assessment Report")';

  const classifications = reference?.reportClassifications || [
    'Confidential — Internal Assessment',
  ];
  const classSelect = makeSelect('rpt-classification', classifications, classifications[0]);

  const preparedByInput = el('input', 'field-input is-full');
  preparedByInput.id = 'rpt-prepared-by';
  preparedByInput.type = 'text';
  preparedByInput.maxLength = 120;
  preparedByInput.placeholder = 'Optional analyst / author name';

  const execNoteInput = el('textarea', 'field-textarea');
  execNoteInput.id = 'rpt-exec-note';
  execNoteInput.maxLength = 2000;
  execNoteInput.placeholder = 'Optional note appended to the Executive Summary (never modifies DB findings)';

  const optGrid = el('div', 'report-check-grid span-full');
  const includeMediaOpt = makeCheckOption(
    'rpt-inc-media',
    'Include Evidence Images & Excerpts',
    'Embeds verified PNG/JPEG screenshots and capped text/JSON excerpts from the Vault.',
    true
  );
  const includeRetestsOpt = makeCheckOption(
    'rpt-inc-retests',
    'Include Retesting Results',
    'Adds before/after request comparisons and verified remediation outcomes.',
    true
  );
  const includeMethodOpt = makeCheckOption(
    'rpt-inc-method',
    'Include Testing Methodology',
    'Adds assessment objectives, recorded test matrix (where stored), and retest protocol.',
    true
  );
  optGrid.append(includeMediaOpt.label, includeRetestsOpt.label, includeMethodOpt.label);

  const feedback = el('p', 'form-feedback span-full');
  feedback.id = 'rpt-form-error';
  feedback.setAttribute('role', 'alert');
  feedback.setAttribute('aria-live', 'polite');

  form.append(
    makeField('Source Assessment *', asmSelect, { full: true }),
    makeField('Export Format *', formatSelect),
    makeField('Classification Label', classSelect),
    makeField('Report Title', titleInput, { full: true }),
    makeField('Prepared By', preparedByInput, { full: true }),
    makeField('Executive Summary Note', execNoteInput, { full: true }),
    optGrid,
    feedback
  );

  const readPayload = (formatOverride = null) => ({
    assessmentId: asmSelect.value,
    format: formatOverride || formatSelect.value,
    title: titleInput.value.trim(),
    classificationLabel: classSelect.value,
    preparedBy: preparedByInput.value.trim(),
    executiveNote: execNoteInput.value.trim(),
    includeEvidenceImages: includeMediaOpt.input.checked,
    includeRetests: includeRetestsOpt.input.checked,
    includeMethodology: includeMethodOpt.input.checked,
  });

  const cancelBtn = el('button', 'btn btn-glass btn-sm', 'Cancel');
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', closeModal);

  const previewBtn = el('button', 'btn btn-glass btn-sm', 'Live Preview');
  previewBtn.type = 'button';

  const submitBtn = el('button', 'btn btn-luminous btn-sm', 'Generate & Save');
  submitBtn.type = 'submit';

  const doGenerate = async () => {
    feedback.textContent = '';
    submitBtn.disabled = true;
    previewBtn.disabled = true;
    submitBtn.textContent = 'Generating...';
    try {
      const payload = readPayload();
      const created = await generateReport(payload);
      closeModal();
      showToast(`Generated ${created.format.toUpperCase()} report ${created.id} (${created.versionLabel})`);
      if (onGenerated) await onGenerated(created);
    } catch (err) {
      feedback.textContent = `Error: ${err.message || 'Failed to generate report.'}`;
      asmSelect.setAttribute('aria-invalid', 'true');
      asmSelect.setAttribute('aria-describedby', feedback.id);
    } finally {
      submitBtn.disabled = false;
      previewBtn.disabled = false;
      submitBtn.textContent = 'Generate & Save';
    }
  };

  previewBtn.addEventListener('click', () => {
    feedback.textContent = '';
    const payload = readPayload('html');
    const params = new URLSearchParams({
      assessmentId: payload.assessmentId,
      title: payload.title,
      classificationLabel: payload.classificationLabel,
      preparedBy: payload.preparedBy,
      executiveNote: payload.executiveNote,
      includeEvidenceImages: String(payload.includeEvidenceImages),
      includeRetests: String(payload.includeRetests),
      includeMethodology: String(payload.includeMethodology),
    });
    const asm = assessments.find((a) => a.id === payload.assessmentId);
    openReportPreviewModal({
      title: payload.title || `${asm?.name || payload.assessmentId} — Live Preview`,
      subtitle: `${payload.assessmentId} · Live Unsaved HTML Re-Render`,
      previewUrl: `/api/v1/reports/preview?${params.toString()}`,
    });
  });

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    doGenerate();
  });
  submitBtn.addEventListener('click', doGenerate);

  openModal({
    title: 'Generate Professional Security Report',
    subtitle: 'Data is sourced strictly from SQLite records — missing fields display as "Not recorded"',
    bodyNodes: [form],
    footerNodes: [cancelBtn, previewBtn, submitBtn],
    size: 'wide',
  });
}

export function renderReportsView(container, reports, reportStats, { assessments, reference, onRefresh }) {
  clear(container);

  const state = {
    search: '',
    assessmentId: '',
    format: '',
    sort: 'newest',
  };

  // Top Header Plane
  const headPlane = el('div', 'glass-plane');
  const headRow = el('div', 'section-heading-row');
  const headText = el('div');
  headText.append(
    el('h1', 'section-title', 'Reports Dashboard'),
    el(
      'p',
      'section-desc',
      'Generate, preview, verify, and download professional PDF and print-friendly HTML assessment reports directly from persistent SQLite data.'
    )
  );

  const headActions = el('div', 'inline-actions');
  const origDocxLink = el('a', 'btn btn-glass btn-sm', 'Original .docx');
  origDocxLink.href = '/api/report';

  const generateBtn = el('button', 'btn btn-luminous btn-sm', '+ Generate Report');
  generateBtn.type = 'button';
  generateBtn.addEventListener('click', () =>
    openGenerateReportModal({
      assessments,
      reference,
      onGenerated: onRefresh,
    })
  );

  headActions.append(origDocxLink, generateBtn);
  headRow.append(headText, headActions);
  headPlane.append(headRow);
  container.append(headPlane);

  // Unified Stat Ribbon
  const stats = reportStats || {
    totalReports: reports.length,
    pdfReports: reports.filter((r) => r.format === 'pdf').length,
    htmlReports: reports.filter((r) => r.format === 'html').length,
    assessmentsCovered: new Set(reports.map((r) => r.assessmentRef)).size,
  };

  const ribbon = el('div', 'glass-plane stat-ribbon');
  const cells = [
    [String(stats.totalReports), 'Generated Reports', 'Stored outside public/ with SHA-256'],
    [String(stats.pdfReports), 'PDF Exports', 'A4 layout with page numbering'],
    [String(stats.htmlReports), 'HTML Exports', 'Print-friendly & XSS-escaped'],
    [String(stats.assessmentsCovered), 'Assessments Covered', 'Versioned history per target'],
  ];
  for (const [val, label, sub] of cells) {
    const cell = el('div', 'stat-cell');
    cell.append(el('span', 'stat-value', val), el('span', 'stat-label', label), el('span', 'stat-sub', sub));
    ribbon.append(cell);
  }
  container.append(ribbon);

  // Reports History Table Plane
  const listPlane = el('div', 'glass-plane');
  listPlane.append(
    el('h2', 'section-title', 'Generated Report History'),
    el('p', 'section-desc', 'Every generated report is versioned per assessment and verified with a SHA-256 integrity hash.')
  );

  const toolbar = el('div', 'toolbar-row');
  const searchInput = el('input', 'field-input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Search by ID, title, assessment ref, version, or author...';
  searchInput.setAttribute('aria-label', 'Search generated reports');

  const asmFilter = makeSelect(
    'rpt-filter-asm',
    [
      { value: '', label: 'All assessments' },
      ...assessments.map((a) => ({ value: a.id, label: `${a.id} — ${a.name}` })),
    ],
    ''
  );
  asmFilter.className = 'field-select';
  asmFilter.setAttribute('aria-label', 'Filter reports by assessment');

  const fmtFilter = makeSelect(
    'rpt-filter-fmt',
    [
      { value: '', label: 'All formats' },
      { value: 'pdf', label: 'PDF' },
      { value: 'html', label: 'HTML' },
    ],
    ''
  );
  fmtFilter.className = 'field-select';
  fmtFilter.setAttribute('aria-label', 'Filter reports by format');

  const sortSelect = makeSelect(
    'rpt-sort',
    [
      { value: 'newest', label: 'Newest first' },
      { value: 'oldest', label: 'Oldest first' },
      { value: 'version', label: 'Assessment & version' },
      { value: 'title', label: 'Title A–Z' },
    ],
    'newest'
  );
  sortSelect.className = 'field-select';
  sortSelect.setAttribute('aria-label', 'Sort reports');

  toolbar.append(searchInput, asmFilter, fmtFilter, sortSelect);
  listPlane.append(toolbar);

  const tableHost = el('div', 'table-wrap');
  listPlane.append(tableHost);
  container.append(listPlane);

  const handlePreview = (report) => {
    const isPdfHtmlPreview = report.format === 'pdf';
    const url = isPdfHtmlPreview ? `${report.previewUrl}?mode=html` : report.previewUrl;
    openReportPreviewModal({
      title: `${report.title}`,
      subtitle: isPdfHtmlPreview
        ? `${report.id} · ${report.assessmentRef} · ${report.versionLabel} · Live HTML Re-Render (Archived PDF on disk)`
        : `${report.id} · ${report.assessmentRef} · ${report.versionLabel} · Archived HTML File`,
      previewUrl: url,
      report,
      onDeleted: onRefresh,
    });
  };

  const renderTable = () => {
    clear(tableHost);
    const term = state.search.trim().toLowerCase();
    const filtered = reports.filter((r) => {
      if (state.assessmentId && r.assessmentId !== state.assessmentId && r.assessmentRef !== state.assessmentId) {
        return false;
      }
      if (state.format && r.format !== state.format) return false;
      if (term) {
        const hay = `${r.id} ${r.title} ${r.assessmentRef} ${r.assessmentName} ${r.versionLabel} ${r.preparedBy}`.toLowerCase();
        if (!hay.includes(term)) return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      if (state.sort === 'oldest') return String(a.createdAt).localeCompare(String(b.createdAt));
      if (state.sort === 'version') {
        const cmp = String(a.assessmentRef).localeCompare(String(b.assessmentRef));
        return cmp !== 0 ? cmp : b.versionNumber - a.versionNumber;
      }
      if (state.sort === 'title') return String(a.title).localeCompare(String(b.title));
      return String(b.createdAt).localeCompare(String(a.createdAt));
    });

    if (!filtered.length) {
      tableHost.append(
        el(
          'div',
          'empty-state',
          reports.length
            ? 'No generated reports match your current filters.'
            : 'No generated reports yet. Click "+ Generate Report" to export your first PDF or print-friendly HTML assessment report.'
        )
      );
      return;
    }

    const table = el('table');
    const thead = el('thead');
    const hRow = el('tr');
    for (const h of ['Report & Assessment', 'Version', 'Format', 'Findings Snapshot', 'Generated', 'Size', 'Actions']) {
      hRow.append(el('th', '', h));
    }
    thead.append(hRow);

    const tbody = el('tbody');
    for (const report of filtered) {
      const tr = el('tr');

      const titleTd = el('td');
      const titleBtn = el('button', 'table-title-btn', report.title);
      titleBtn.type = 'button';
      titleBtn.addEventListener('click', () => handlePreview(report));
      titleTd.append(
        titleBtn,
        el('span', 'cell-sub', `${report.id} · ${report.assessmentRef}${report.assessmentExists ? '' : ' (archived source)'}`)
      );

      const verTd = el('td', 'field-mono', report.versionLabel);

      const fmtTd = el('td');
      fmtTd.append(
        el(
          'span',
          `report-format-badge ${report.format === 'pdf' ? 'fmt-pdf' : 'fmt-html'}`,
          report.format.toUpperCase()
        )
      );

      const sumTd = el('td');
      sumTd.append(
        el('span', '', buildSeveritySummaryText(report.summary)),
        el('span', 'cell-sub', `${report.summary.evidence} evidence · ${report.summary.retests} retest(s)`)
      );

      const dateTd = el('td', 'field-mono', formatTimestamp(report.createdAt));
      const sizeTd = el('td', 'field-mono', formatBytes(report.fileSize));

      const actTd = el('td');
      const actions = el('div', 'inline-actions');

      const prevBtn = el('button', 'btn btn-glass btn-xs', 'Preview');
      prevBtn.type = 'button';
      prevBtn.addEventListener('click', () => handlePreview(report));

      const dlLink = el('a', 'btn btn-glass btn-xs', 'Download');
      dlLink.href = report.downloadUrl;

      const delBtn = el('button', 'btn btn-danger btn-xs', 'Delete');
      delBtn.type = 'button';
      delBtn.addEventListener('click', () => {
        openConfirmModal({
          title: `Delete Report ${report.id}?`,
          message: `Permanently delete "${report.title}" (${report.versionLabel}, ${report.format.toUpperCase()})? Source assessment records, findings, evidence, retests, and the original .docx report are never affected.`,
          confirmLabel: 'Delete Report',
          destructive: true,
          onConfirm: async () => {
            await deleteReportRecord(report.id);
            showToast(`Deleted report ${report.id}`);
            await onRefresh();
          },
        });
      });

      actions.append(prevBtn, dlLink, delBtn);
      actTd.append(actions);

      tr.append(titleTd, verTd, fmtTd, sumTd, dateTd, sizeTd, actTd);
      tbody.append(tr);
    }

    table.append(thead, tbody);
    tableHost.append(table);
  };

  searchInput.addEventListener('input', () => {
    state.search = searchInput.value;
    renderTable();
  });
  asmFilter.addEventListener('change', () => {
    state.assessmentId = asmFilter.value;
    renderTable();
  });
  fmtFilter.addEventListener('change', () => {
    state.format = fmtFilter.value;
    renderTable();
  });
  sortSelect.addEventListener('change', () => {
    state.sort = sortSelect.value;
    renderTable();
  });

  renderTable();

  // Preserved Original DOCX Baseline Card
  const baselinePlane = el('div', 'glass-plane');
  const baseRow = el('div', 'section-heading-row');
  const baseText = el('div');
  baseText.append(
    el('h2', 'section-title', 'Preserved Original Assessment Report'),
    el(
      'p',
      'section-desc',
      'Immutable historical baseline file: OWASP_Juice_Shop_Web_Application_Security_Assessment_Report_UPDATED.docx. Separate from newly generated SentinelX PDF/HTML reports and protected against deletion.'
    )
  );
  const baseDl = el('a', 'btn btn-glass btn-sm', 'Download Original .docx');
  baseDl.href = '/api/report';
  baseRow.append(baseText, baseDl);
  baselinePlane.append(baseRow);
  container.append(baselinePlane);
}
