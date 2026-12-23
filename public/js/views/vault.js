import {
  deleteEvidenceRecord,
  fetchEvidenceDetail,
  fetchEvidenceTextPreview,
  updateEvidenceMetadata,
  uploadEvidence,
  verifyEvidenceIntegrity,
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

function mimeBadgeLabel(mimeType) {
  if (mimeType === 'image/png') return 'PNG';
  if (mimeType === 'image/jpeg') return 'JPEG';
  if (mimeType === 'image/webp') return 'WebP';
  if (mimeType === 'application/json') return 'JSON';
  if (mimeType === 'text/plain') return 'TXT';
  return mimeType || 'FILE';
}

export function openEvidenceUploadModal({ assessments, findings, retests, reference, prefill = {}, onUploaded }) {
  const form = el('form', 'form-grid');
  form.noValidate = true;

  const dropZone = el('label', 'drop-zone span-full');
  const fileInput = el('input');
  fileInput.type = 'file';
  fileInput.id = 'ev-file-input';
  fileInput.accept = '.png,.jpg,.jpeg,.webp,.txt,.json,image/png,image/jpeg,image/webp,text/plain,application/json';
  const fileLabel = el('strong', '', 'Select or drop an evidence file (max 5 MB)');
  const fileHint = el(
    'span',
    'field-hint',
    'Allowed: PNG, JPEG, WebP, TXT, JSON. HTML, SVG, executables, and spoofed MIME types are rejected.'
  );
  dropZone.append(fileLabel, fileInput, fileHint);

  dropZone.addEventListener('dragover', (event) => {
    event.preventDefault();
    dropZone.classList.add('is-dragover');
  });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('is-dragover'));
  dropZone.addEventListener('drop', (event) => {
    event.preventDefault();
    dropZone.classList.remove('is-dragover');
    if (event.dataTransfer?.files?.length) {
      fileInput.files = event.dataTransfer.files;
      updatePickedLabel();
    }
  });

  const titleInput = el('input', 'field-input is-full');
  titleInput.id = 'ev-title';
  titleInput.type = 'text';
  titleInput.placeholder = 'Optional title (defaults to sanitized filename)';

  const updatePickedLabel = () => {
    const f = fileInput.files?.[0];
    if (f) {
      fileLabel.textContent = `Selected: ${f.name} (${formatBytes(f.size)})`;
      if (!titleInput.value.trim()) {
        titleInput.value = f.name;
      }
    } else {
      fileLabel.textContent = 'Select or drop an evidence file (max 5 MB)';
    }
  };
  fileInput.addEventListener('change', updatePickedLabel);

  const categorySelect = makeSelect(
    'ev-category',
    reference?.evidenceCategories || ['Screenshot'],
    prefill.category || 'Screenshot'
  );

  const asmSelect = makeSelect(
    'ev-assessment',
    [
      { value: '', label: 'None (unlinked)' },
      ...assessments.map((a) => ({ value: a.id, label: `${a.id} — ${a.name}` })),
    ],
    prefill.assessmentId || ''
  );

  const findingSelect = makeSelect(
    'ev-finding',
    [
      { value: '', label: 'None (unlinked)' },
      ...findings.map((f) => ({ value: f.id, label: `${f.id} — ${f.title}` })),
    ],
    prefill.findingId || ''
  );

  const retestSelect = makeSelect(
    'ev-retest',
    [
      { value: '', label: 'None (unlinked)' },
      ...retests.map((r) => ({ value: r.id, label: `${r.id} — ${r.findingId} (${r.retestResult})` })),
    ],
    prefill.retestId || ''
  );

  const captionInput = el('input', 'field-input is-full');
  captionInput.id = 'ev-caption';
  captionInput.type = 'text';
  captionInput.placeholder = 'Short caption (e.g., HTTP 400 after parameterized fix)';

  const descInput = el('textarea', 'field-textarea');
  descInput.id = 'ev-description';
  descInput.placeholder = 'Describe how this evidence was captured and what it demonstrates.';

  const errorLine = el('p', 'form-feedback span-full');
  errorLine.id = 'ev-upload-error';
  errorLine.setAttribute('role', 'alert');
  errorLine.setAttribute('aria-live', 'polite');

  form.append(
    dropZone,
    makeField('Evidence Title', titleInput, { full: true }),
    makeField('Category', categorySelect),
    makeField('Linked Assessment', asmSelect),
    makeField('Linked Finding', findingSelect),
    makeField('Linked Retest', retestSelect),
    makeField('Caption', captionInput, { full: true }),
    makeField('Description', descInput, { full: true }),
    errorLine
  );

  const cancelBtn = el('button', 'btn btn-glass btn-sm', 'Cancel');
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', () => closeModal());

  const uploadBtn = el('button', 'btn btn-luminous btn-sm', 'Verify & Upload');
  uploadBtn.type = 'button';

  const handleSubmit = async (event) => {
    event?.preventDefault();
    errorLine.textContent = '';
    fileInput.removeAttribute('aria-invalid');
    fileInput.removeAttribute('aria-describedby');

    const picked = fileInput.files?.[0];
    if (!picked) {
      errorLine.textContent = 'Error: Select a supported evidence file before uploading.';
      fileInput.setAttribute('aria-invalid', 'true');
      fileInput.setAttribute('aria-describedby', errorLine.id);
      fileInput.focus();
      return;
    }
    if (picked.size === 0) {
      errorLine.textContent = 'Error: Empty files cannot be uploaded to the Evidence Vault.';
      fileInput.setAttribute('aria-invalid', 'true');
      fileInput.setAttribute('aria-describedby', errorLine.id);
      fileInput.focus();
      return;
    }
    if (picked.size > 5 * 1024 * 1024) {
      errorLine.textContent = 'Error: File exceeds the strict 5 MB maximum upload limit.';
      fileInput.setAttribute('aria-invalid', 'true');
      fileInput.setAttribute('aria-describedby', errorLine.id);
      fileInput.focus();
      return;
    }

    const fd = new FormData();
    fd.append('file', picked);
    fd.append('title', titleInput.value.trim());
    fd.append('category', categorySelect.value);
    fd.append('caption', captionInput.value.trim());
    fd.append('description', descInput.value.trim());
    if (asmSelect.value) fd.append('assessmentId', asmSelect.value);
    if (findingSelect.value) fd.append('findingId', findingSelect.value);
    if (retestSelect.value) fd.append('retestId', retestSelect.value);

    uploadBtn.disabled = true;
    uploadBtn.textContent = 'Uploading...';
    try {
      const saved = await uploadEvidence(fd);
      showToast(`Uploaded ${saved.id} (SHA-256 verified)`);
      closeModal();
      await onUploaded?.(saved);
    } catch (err) {
      errorLine.textContent = `Error: ${err?.message || 'Evidence upload rejected by server validation.'}`;
      uploadBtn.disabled = false;
      uploadBtn.textContent = 'Verify & Upload';
    }
  };

  form.addEventListener('submit', handleSubmit);
  uploadBtn.addEventListener('click', handleSubmit);

  openModal({
    title: 'Upload Evidence to Vault',
    subtitle: 'Files are verified by magic bytes, hashed with SHA-256, assigned a UUID filename, and stored outside public static directories.',
    bodyNodes: [form],
    footerNodes: [cancelBtn, uploadBtn],
    size: 'wide',
  });
}

function openEvidenceEditModal(item, { assessments, findings, retests, reference, onSaved }) {
  const form = el('form', 'form-grid');
  form.noValidate = true;

  const titleInput = el('input', 'field-input is-full');
  titleInput.id = 'ev-edit-title';
  titleInput.value = item.title;

  const categorySelect = makeSelect(
    'ev-edit-category',
    reference?.evidenceCategories || ['Screenshot'],
    item.category
  );

  const asmSelect = makeSelect(
    'ev-edit-asm',
    [
      { value: '', label: 'None (unlinked)' },
      ...assessments.map((a) => ({ value: a.id, label: `${a.id} — ${a.name}` })),
    ],
    item.assessmentId || ''
  );

  const findingSelect = makeSelect(
    'ev-edit-finding',
    [
      { value: '', label: 'None (unlinked)' },
      ...findings.map((f) => ({ value: f.id, label: `${f.id} — ${f.title}` })),
    ],
    item.findingId || ''
  );

  const retestSelect = makeSelect(
    'ev-edit-retest',
    [
      { value: '', label: 'None (unlinked)' },
      ...retests.map((r) => ({ value: r.id, label: `${r.id} — ${r.findingId}` })),
    ],
    item.retestId || ''
  );

  const captionInput = el('input', 'field-input is-full');
  captionInput.id = 'ev-edit-caption';
  captionInput.value = item.caption || '';

  const descInput = el('textarea', 'field-textarea');
  descInput.id = 'ev-edit-desc';
  descInput.value = item.description || '';

  const errorLine = el('p', 'form-feedback span-full');
  errorLine.id = 'ev-edit-error';
  errorLine.setAttribute('role', 'alert');
  errorLine.setAttribute('aria-live', 'polite');

  form.append(
    makeField('Title *', titleInput, { full: true }),
    makeField('Category', categorySelect),
    makeField('Linked Assessment', asmSelect),
    makeField('Linked Finding', findingSelect),
    makeField('Linked Retest', retestSelect),
    makeField('Caption', captionInput, { full: true }),
    makeField('Description', descInput, { full: true }),
    errorLine
  );

  const cancelBtn = el('button', 'btn btn-glass btn-sm', 'Cancel');
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', () => closeModal());

  const saveBtn = el('button', 'btn btn-luminous btn-sm', 'Save Metadata');
  saveBtn.type = 'button';

  const handleSave = async (event) => {
    event?.preventDefault();
    errorLine.textContent = '';
    titleInput.removeAttribute('aria-invalid');
    titleInput.removeAttribute('aria-describedby');
    if (!titleInput.value.trim()) {
      errorLine.textContent = 'Error: Evidence title cannot be empty.';
      titleInput.setAttribute('aria-invalid', 'true');
      titleInput.setAttribute('aria-describedby', errorLine.id);
      titleInput.focus();
      return;
    }
    saveBtn.disabled = true;
    saveBtn.textContent = 'Saving...';
    try {
      await updateEvidenceMetadata(item.id, {
        title: titleInput.value.trim(),
        category: categorySelect.value,
        caption: captionInput.value.trim(),
        description: descInput.value.trim(),
        assessmentId: asmSelect.value || null,
        findingId: findingSelect.value || null,
        retestId: retestSelect.value || null,
      });
      showToast(`Updated ${item.id} metadata`);
      closeModal();
      await onSaved?.();
    } catch (err) {
      errorLine.textContent = `Error: ${err?.message || 'Unable to update metadata.'}`;
      saveBtn.disabled = false;
      saveBtn.textContent = 'Save Metadata';
    }
  };

  form.addEventListener('submit', handleSave);
  saveBtn.addEventListener('click', handleSave);

  openModal({
    title: `Edit Evidence Metadata · ${item.id}`,
    subtitle: `${item.originalFilename} · File bytes and SHA-256 hash remain immutable.`,
    bodyNodes: [form],
    footerNodes: [cancelBtn, saveBtn],
    size: 'wide',
  });
}

export async function openEvidenceDetailModal(id, context) {
  try {
    const item = await fetchEvidenceDetail(id);

    const previewBox = el('div', 'evidence-preview-box');
    if (item.mimeType.startsWith('image/')) {
      const img = el('img');
      img.src = item.viewUrl;
      img.alt = item.title;
      img.referrerPolicy = 'no-referrer';
      previewBox.append(img);
    } else {
      const pre = el('pre', 'evidence-preview-text', 'Loading text preview...');
      previewBox.append(pre);
      fetchEvidenceTextPreview(item.viewUrl)
        .then((txt) => {
          pre.textContent = txt;
        })
        .catch((err) => {
          pre.textContent = err.message || 'Preview unavailable.';
        });
    }

    const metaGrid = el('div', 'detail-grid');
    for (const [label, value] of [
      ['Evidence ID', item.id],
      ['Original Filename', item.originalFilename],
      ['Verified MIME Type', item.mimeType],
      ['File Size', formatBytes(item.fileSize)],
      ['Category', item.category],
      ['Storage Source', item.storageSource === 'imported' ? 'Immutable Original Archive' : 'Isolated Vault (UUID)'],
      ['Linked Assessment', item.assessmentName ? `${item.assessmentName} (${item.assessmentId})` : 'Unlinked'],
      ['Linked Finding', item.findingTitle ? `${item.findingTitle} (${item.findingId})` : 'Unlinked'],
      ['Linked Retest', item.retestId || 'Unlinked'],
      ['Uploaded / Recorded', formatTimestamp(item.createdAt)],
    ]) {
      const cell = el('div');
      cell.append(el('div', 'fact-label', label), el('div', 'fact-val', value));
      metaGrid.append(cell);
    }

    const hashSection = el('div', 'detail-section');
    hashSection.append(el('h4', '', 'SHA-256 Integrity Hash'));
    const hashRow = el('div', 'dialog-hash-row');
    hashRow.append(el('code', 'hash-code', item.sha256Hash));
    const hashBtns = el('div', 'inline-actions');
    const copyHashBtn = el('button', 'btn btn-glass btn-xs', 'Copy Hash');
    copyHashBtn.type = 'button';
    copyHashBtn.addEventListener('click', () => copyText(item.sha256Hash, 'SHA-256 copied'));
    const verifyBtn = el('button', 'btn btn-glass btn-xs', 'Verify Integrity');
    verifyBtn.type = 'button';
    hashBtns.append(copyHashBtn, verifyBtn);
    hashRow.append(hashBtns);
    hashSection.append(hashRow);

    const verifyBanner = el('div');
    verifyBanner.setAttribute('role', 'status');
    verifyBanner.setAttribute('aria-live', 'polite');
    verifyBanner.hidden = true;
    hashSection.append(verifyBanner);

    verifyBtn.addEventListener('click', async () => {
      verifyBtn.disabled = true;
      verifyBtn.textContent = 'Checking...';
      try {
        const res = await verifyEvidenceIntegrity(item.id);
        verifyBanner.hidden = false;
        verifyBanner.className = res.verified ? 'integrity-ok' : 'integrity-bad';
        verifyBanner.textContent = res.verified
          ? `Integrity verified on disk at ${formatTimestamp(res.verifiedAt)}. Stored and live SHA-256 hashes match (${res.computedSizeBytes} bytes).`
          : `Integrity mismatch detected! Stored: ${res.storedSha256}, computed: ${res.computedSha256}.`;
      } catch (err) {
        verifyBanner.hidden = false;
        verifyBanner.className = 'integrity-bad';
        verifyBanner.textContent = err.message || 'Verification failed.';
      } finally {
        verifyBtn.disabled = false;
        verifyBtn.textContent = 'Verify Integrity';
      }
    });

    const bodyNodes = [previewBox, metaGrid, hashSection];
    if (item.caption) {
      const s = el('div', 'detail-section');
      s.append(el('h4', '', 'Caption'), el('p', 'detail-pre', item.caption));
      bodyNodes.push(s);
    }
    if (item.description) {
      const s = el('div', 'detail-section');
      s.append(el('h4', '', 'Description'), el('p', 'detail-pre', item.description));
      bodyNodes.push(s);
    }

    const footerNodes = [];
    const dlLink = el('a', 'btn btn-glass btn-sm', 'Download');
    dlLink.href = item.downloadUrl;
    footerNodes.push(dlLink);

    const editBtn = el('button', 'btn btn-glass btn-sm', 'Edit Metadata');
    editBtn.type = 'button';
    editBtn.addEventListener('click', () => {
      closeModal();
      openEvidenceEditModal(item, {
        ...context,
        onSaved: context.onRefresh,
      });
    });
    footerNodes.push(editBtn);

    if (!item.isOriginalSeed) {
      const delBtn = el('button', 'btn btn-danger btn-sm', 'Delete');
      delBtn.type = 'button';
      delBtn.addEventListener('click', () => {
        closeModal();
        openConfirmModal({
          title: `Delete ${item.id}?`,
          subtitle: item.title,
          message: 'This uploaded vault record and its isolated UUID file on disk will be permanently deleted.',
          confirmLabel: 'Delete Evidence',
          destructive: true,
          onConfirm: async () => {
            await deleteEvidenceRecord(item.id);
            showToast(`Deleted evidence ${item.id}`);
            await context.onRefresh?.();
          },
        });
      });
      footerNodes.push(delBtn);
    }

    const doneBtn = el('button', 'btn btn-luminous btn-sm', 'Done');
    doneBtn.type = 'button';
    doneBtn.addEventListener('click', () => closeModal());
    footerNodes.push(doneBtn);

    openModal({
      title: item.title,
      subtitle: `${item.id} · ${mimeBadgeLabel(item.mimeType)} · ${formatBytes(item.fileSize)}${item.isOriginalSeed ? ' · Immutable Original' : ''}`,
      bodyNodes,
      footerNodes,
      size: 'wide',
    });
  } catch (err) {
    showToast(err?.message || 'Unable to load evidence details', 'error');
  }
}

export function renderVaultView(container, evidenceItems, { assessments, findings, retests, reference, onRefresh }) {
  clear(container);

  const headerPanel = el('section', 'glass-plane');
  const topRow = el('div', 'section-heading-row');
  const titleWrap = el('div');
  titleWrap.append(
    el('h1', 'section-title', 'Evidence Vault'),
    el(
      'p',
      'section-desc',
      'SHA-256 verified evidence storage isolated outside public static directories. Supports PNG, JPEG, WebP, TXT, and JSON up to 5 MB.'
    )
  );
  const uploadBtn = el('button', 'btn btn-luminous btn-sm', '+ Upload Evidence');
  uploadBtn.type = 'button';
  uploadBtn.addEventListener('click', () =>
    openEvidenceUploadModal({ assessments, findings, retests, reference, onUploaded: onRefresh })
  );
  topRow.append(titleWrap, uploadBtn);

  const toolbar = el('div', 'toolbar-row');
  const searchInput = el('input', 'field-input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Search by ID, title, filename, or SHA-256...';
  searchInput.setAttribute('aria-label', 'Search evidence vault');

  const categorySelect = el('select', 'field-select');
  categorySelect.setAttribute('aria-label', 'Filter by category');
  categorySelect.append(Object.assign(el('option', '', 'All categories'), { value: '' }));
  for (const c of reference?.evidenceCategories || []) {
    categorySelect.append(Object.assign(el('option', '', c), { value: c }));
  }

  const findingSelect = el('select', 'field-select');
  findingSelect.setAttribute('aria-label', 'Filter by finding');
  findingSelect.append(Object.assign(el('option', '', 'All findings'), { value: '' }));
  for (const f of findings) {
    findingSelect.append(Object.assign(el('option', '', `${f.id} — ${f.title}`), { value: f.id }));
  }

  const sortSelect = el('select', 'field-select');
  sortSelect.setAttribute('aria-label', 'Sort evidence');
  for (const [val, label] of [
    ['newest', 'Sort: Newest'],
    ['oldest', 'Sort: Oldest'],
    ['size', 'Sort: File Size'],
    ['title', 'Sort: Title'],
  ]) {
    sortSelect.append(Object.assign(el('option', '', label), { value: val }));
  }

  toolbar.append(searchInput, categorySelect, findingSelect, sortSelect);
  headerPanel.append(topRow, toolbar);

  const grid = el('div', 'vault-grid');

  const draw = () => {
    const q = searchInput.value.trim().toLowerCase();
    const cat = categorySelect.value;
    const fId = findingSelect.value;
    const sortBy = sortSelect.value;

    const filtered = evidenceItems.filter((item) => {
      if (cat && item.category !== cat) return false;
      if (fId && item.findingId !== fId) return false;
      if (!q) return true;
      return [
        item.id,
        item.title,
        item.originalFilename,
        item.description,
        item.caption,
        item.sha256Hash,
        item.findingId,
        item.assessmentId,
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });

    filtered.sort((a, b) => {
      if (sortBy === 'oldest') return String(a.createdAt).localeCompare(String(b.createdAt));
      if (sortBy === 'size') return (b.fileSize || 0) - (a.fileSize || 0);
      if (sortBy === 'title') return String(a.title).localeCompare(String(b.title));
      return String(b.createdAt).localeCompare(String(a.createdAt));
    });

    clear(grid);
    if (filtered.length === 0) {
      grid.append(el('div', 'glass-plane empty-state', 'No evidence items match your filters.'));
      return;
    }

    for (const item of filtered) {
      const card = el('article', 'glass-plane glass-interactive vault-card');

      const thumbBtn = el('button', 'vault-thumb');
      thumbBtn.type = 'button';
      thumbBtn.setAttribute('aria-label', `Inspect ${item.title}`);
      if (item.mimeType.startsWith('image/')) {
        const img = el('img');
        img.src = item.viewUrl;
        img.alt = item.title;
        img.loading = 'lazy';
        img.referrerPolicy = 'no-referrer';
        thumbBtn.append(img);
      } else {
        const docWrap = el('div', 'vault-thumb-doc');
        docWrap.append(
          el('span', '', mimeBadgeLabel(item.mimeType)),
          el('span', 'cell-sub', item.originalFilename)
        );
        thumbBtn.append(docWrap);
      }
      thumbBtn.addEventListener('click', () =>
        openEvidenceDetailModal(item.id, { assessments, findings, retests, reference, onRefresh })
      );

      const body = el('div', 'vault-card-body');
      const metaLine = el('div', 'evidence-meta-line');
      metaLine.append(
        el('span', 'field-mono', item.id),
        el('span', '', '·'),
        el('span', '', mimeBadgeLabel(item.mimeType)),
        el('span', '', '·'),
        el('span', '', formatBytes(item.fileSize))
      );

      body.append(metaLine, el('h2', 'vault-card-title', item.title));
      if (item.caption) {
        body.append(el('p', 'cell-sub', item.caption));
      }

      const links = [];
      if (item.findingId) links.push(`Finding: ${item.findingId}`);
      if (item.retestId) links.push(`Retest: ${item.retestId}`);
      if (item.isOriginalSeed) links.push('Immutable Original');
      body.append(el('p', 'field-hint', links.length ? links.join(' · ') : item.category));

      const footer = el('div', 'vault-card-footer');
      footer.append(el('code', 'hash-code', `${item.sha256Hash.slice(0, 12)}…`));
      const btns = el('div', 'inline-actions');
      const inspectBtn = el('button', 'btn btn-glass btn-xs', 'Inspect');
      inspectBtn.type = 'button';
      inspectBtn.addEventListener('click', () =>
        openEvidenceDetailModal(item.id, { assessments, findings, retests, reference, onRefresh })
      );
      const dlLink = el('a', 'btn btn-glass btn-xs', 'Download');
      dlLink.href = item.downloadUrl;
      btns.append(inspectBtn, dlLink);
      footer.append(btns);

      body.append(footer);
      card.append(thumbBtn, body);
      grid.append(card);
    }
  };

  searchInput.addEventListener('input', draw);
  categorySelect.addEventListener('change', draw);
  findingSelect.addEventListener('change', draw);
  sortSelect.addEventListener('change', draw);
  draw();

  container.append(headerPanel, grid);
}
